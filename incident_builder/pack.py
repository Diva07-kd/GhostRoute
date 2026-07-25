"""
GhostRoute — Incident Builder Knowledge Pack
===============================================
Adapts the Incident Builder and Case Management Engine under BaseKnowledgePack lifecycle controls.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional, Dict
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from incident_builder.models import Incident, IncidentCase
from incident_builder.incident_builder import IncidentBuilder
from incident_builder.incident_engine import IncidentCaseEngine
from incident_builder.incident_merger import IncidentMerger
from incident_builder.query import IncidentQueryService
from incident_builder.statistics import IncidentStatisticsCompiler
from incident_builder.validators import IncidentValidator
from incident_builder.export import IncidentExporter
from attack_graph.models import AttackGraph, AttackChain, IncidentCandidate

log = structlog.get_logger(__name__)


class IncidentBuilderKnowledgePack(BaseKnowledgePack):
    """
    Stateful Incident Builder & Case Management Knowledge Pack.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None

        # Components
        self.builder = IncidentBuilder()
        self.engine = IncidentCaseEngine()
        self.merger = IncidentMerger()
        self.validator = IncidentValidator()
        self.exporter = IncidentExporter()
        self.stats_compiler = IncidentStatisticsCompiler()

        # Stateful maps
        self.incidents_map: Dict[str, Incident] = {}
        self.query_service = IncidentQueryService(self.incidents_map)

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("name", "incident_builder"),
                    title=data.get("title", "Incident Builder"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Team"),
                    license=data.get("license", "Apache-2.0"),
                    priority=data.get("priority", 150),
                )
            else:
                self._metadata = PackMetadata(
                    name="incident_builder",
                    title="Incident Builder & Case Engine",
                    description="Investigation case building, blast radius scoping, and SOAR readiness.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=150,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Clear state and reset engines."""
        self.incidents_map.clear()
        self.engine = IncidentCaseEngine()
        self.query_service = IncidentQueryService(self.incidents_map)
        log.info("incident_builder_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.incidents_map.clear()
        self.engine = IncidentCaseEngine()
        self.status = PackStatus.UNLOADED
        return True

    def build_case(
        self,
        events: List[Any],
        detections: List[Any],
        evidence: List[Any],
        attack_graph: AttackGraph,
        chains: List[AttackChain],
        candidates: List[IncidentCandidate]
    ) -> IncidentCase:
        """Construct the unified Incident and wrap it inside a tracking IncidentCase."""
        incident = self.builder.build_incident(
            events=events,
            detections=detections,
            evidence=evidence,
            attack_graph=attack_graph,
            chains=chains,
            candidates=candidates
        )

        # Store in state maps
        self.incidents_map[incident.incident_id] = incident
        
        # Instantiate/sync Query Service
        self.query_service = IncidentQueryService(self.incidents_map)

        # Register Case in management engine
        case = self.engine.create_case(incident)
        
        log.info(
            "incident_case_built_successfully",
            incident_id=incident.incident_id,
            case_id=case.case_id,
            severity=incident.severity
        )
        return case

    def validate_contents(self) -> List[str]:
        """Verify structural completeness and timeline integrity across all active incidents."""
        errors = []
        for inc in self.incidents_map.values():
            errors.extend(self.validator.validate_incident(inc))
        return errors

    def get_statistics(self) -> Any:
        """Aggregate operational KPIs and ratios."""
        return self.stats_compiler.compile_statistics(list(self.incidents_map.values()))
