"""
GhostRoute — Attack Graph Knowledge Pack
===========================================
Coordinates stateful graph building, path traversals, tactic matching,
attributions, query APIs, and exports under the BaseKnowledgePack framework.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import structlog
import networkx as nx

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from attack_graph.models import AttackGraph, AttackPath, AttackChain, IncidentCandidate, AttackNode, AttackEdge
from attack_graph.graph_builder import AttackGraphBuilder
from attack_graph.graph_engine import AttackGraphEngine
from attack_graph.graph_reasoner import AttackGraphReasoner
from attack_graph.path_reconstructor import PathReconstructor
from attack_graph.attack_chain_builder import AttackChainBuilder
from attack_graph.attack_path_ranker import AttackPathRanker
from attack_graph.query import AttackGraphQueryService
from attack_graph.statistics import AttackGraphStatisticsCompiler
from attack_graph.validators import AttackGraphValidator
from attack_graph.export import AttackGraphExporter

# Tactic Detectors
from attack_graph.lateral_movement_detector import LateralMovementDetector
from attack_graph.privilege_escalation_detector import PrivilegeEscalationDetector
from attack_graph.credential_access_detector import CredentialAccessDetector
from attack_graph.persistence_detector import PersistenceDetector
from attack_graph.impact_detector import ImpactDetector

log = structlog.get_logger(__name__)


class AttackGraphKnowledgePack(BaseKnowledgePack):
    """
    Stateful Attack Graph Knowledge Pack orchestrating path traversals and incident grouping.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None

        self.builder = AttackGraphBuilder()
        self.engine = AttackGraphEngine()
        self.reasoner = AttackGraphReasoner()
        self.reconstructor = PathReconstructor()
        self.chain_builder = AttackChainBuilder()
        self.ranker = AttackPathRanker()
        self.validator = AttackGraphValidator()
        self.exporter = AttackGraphExporter()

        # Tactic Detectors
        self.lateral_detector = LateralMovementDetector()
        self.priv_esc_detector = PrivilegeEscalationDetector()
        self.cred_access_detector = CredentialAccessDetector()
        self.persistence_detector = PersistenceDetector()
        self.impact_detector = ImpactDetector()

        # Stateful components
        self.graph = AttackGraph()
        self.paths: List[AttackPath] = []
        self.chains: List[AttackChain] = []
        self.candidates: List[IncidentCandidate] = []

        # Services
        self.query_service = AttackGraphQueryService(
            graph=self.graph,
            paths=self.paths,
            chains=self.chains,
            candidates=self.candidates,
            nodes_map={}
        )
        self.stats_compiler = AttackGraphStatisticsCompiler(
            graph=self.graph,
            paths=self.paths,
            chains=self.chains
        )

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("name", "attack_graph"),
                    title=data.get("title", "Attack Graph Engine"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Team"),
                    license=data.get("license", "Apache-2.0"),
                    priority=data.get("priority", 140),
                )
            else:
                self._metadata = PackMetadata(
                    name="attack_graph",
                    title="Attack Graph Reconstruction Engine",
                    description="Stateful path traversals, graph reasoning, and incident building.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=140,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Clear state and reset database engine."""
        self.graph = AttackGraph()
        self.paths.clear()
        self.chains.clear()
        self.candidates.clear()
        self.engine.clear()
        
        log.info("attack_graph_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.graph = AttackGraph()
        self.paths.clear()
        self.chains.clear()
        self.candidates.clear()
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        """Audit loaded attack paths for loops, cycle dependencies, and timeline errors."""
        return self.validator.validate_graph(
            graph=self.graph,
            paths=self.paths,
            nx_graph=self.engine.get_nx_graph()
        )

    def reconstruct(
        self,
        events: List[Any],
        detections: List[Any],
        evidence: List[Any],
        cti_pack: Optional[Any] = None,
        max_gap_seconds: int = 14400
    ) -> None:
        """Main orchestrator running graph compilation, reasoning, traversals, and ranking."""
        # 1. Build observed graph
        raw_graph = self.builder.build_graph(events, detections, evidence, cti_pack)

        # 2. Reason implicit links
        self.graph = self.reasoner.reason_relations(raw_graph)
        self.engine.set_graph(self.graph)

        # 3. Find loop-free paths
        raw_paths = self.reconstructor.reconstruct_paths(
            nx_graph=self.engine.get_nx_graph(),
            max_gap_seconds=max_gap_seconds
        )

        # 4. Rank and score paths
        self.paths = self.ranker.rank_paths(
            paths=raw_paths,
            nodes_map=self.engine._nodes_map,
            edges_map=self.engine._edges_map
        )

        # 5. Build Chains & Incident Candidates
        self.chains = self.chain_builder.build_chains(self.paths, self.engine._nodes_map)
        self.candidates = self.chain_builder.build_incident_candidates(self.chains, self.engine._nodes_map)

        # Refresh Services binds
        self.query_service = AttackGraphQueryService(
            graph=self.graph,
            paths=self.paths,
            chains=self.chains,
            candidates=self.candidates,
            nodes_map=self.engine._nodes_map
        )
        
        self.stats_compiler = AttackGraphStatisticsCompiler(
            graph=self.graph,
            paths=self.paths,
            chains=self.chains
        )

        log.info(
            "attack_graph_reconstruction_complete",
            path_count=len(self.paths),
            chain_count=len(self.chains),
            candidate_count=len(self.candidates)
        )

    # Tactic detection hooks
    def detect_lateral_movement(self) -> List[str]:
        return self.lateral_detector.detect(self.graph)

    def detect_privilege_escalation(self) -> List[str]:
        return self.priv_esc_detector.detect(self.graph)

    def detect_credential_access(self) -> List[str]:
        return self.cred_access_detector.detect(self.graph)

    def detect_persistence(self) -> List[str]:
        return self.persistence_detector.detect(self.graph)

    def detect_impact(self) -> List[str]:
        return self.impact_detector.detect(self.graph)

    def get_statistics(self) -> Any:
        return self.stats_compiler.compile_statistics()
