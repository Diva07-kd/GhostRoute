"""
GhostRoute — Telemetry Knowledge Pack Coordinator
====================================================
Unified entry point registering the Telemetry Normalization & Correlation pack,
normalizing incoming event streams, resolving entities, tracking timelines,
and compiling statistics.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from telemetry.models import CanonicalTelemetry, EntityReference, TimelineEvent, CorrelationGroup
from telemetry.normalizer import TelemetryNormalizer
from telemetry.entity_resolver import EntityResolver
from telemetry.event_correlation_engine import EventCorrelationEngine
from telemetry.session_tracker import SessionTracker
from telemetry.timeline_builder import TimelineBuilder
from telemetry.evidence_builder import EvidenceBuilder
from telemetry.confidence_engine import CorrelationConfidenceEngine
from telemetry.query import TelemetryQueryService
from telemetry.statistics import TelemetryStatisticsCalculator
from telemetry.validators import TelemetryValidator
from telemetry.export import TelemetryExporter

log = structlog.get_logger(__name__)


class TelemetryKnowledgePack(BaseKnowledgePack):
    """
    Telemetry Knowledge Pack managing normalized event logs lifecycles.
    """

    def __init__(
        self,
        metadata: PackMetadata,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata = metadata

        self.normalizer = TelemetryNormalizer()
        self.entity_resolver = EntityResolver()
        self.correlation_engine = EventCorrelationEngine()
        self.session_tracker = SessionTracker()
        self.timeline_builder = TimelineBuilder()
        self.evidence_builder = EvidenceBuilder()
        self.confidence_engine = CorrelationConfidenceEngine()
        self.validator = TelemetryValidator()

        # Database catalogs
        self.events: Dict[str, CanonicalTelemetry] = {}
        self.entities: Dict[str, EntityReference] = {}
        self.timeline: List[TimelineEvent] = []
        self.groups: List[CorrelationGroup] = []

        # Services
        self.query_service = TelemetryQueryService(
            events=self.events,
            entities=self.entities,
            timeline=self.timeline,
            groups=self.groups,
        )
        self.stats_service = TelemetryStatisticsCalculator(
            events=self.events,
            entities=self.entities,
            timeline=self.timeline,
            groups=self.groups,
        )
        self.exporter = TelemetryExporter(events=self.events, timeline=self.timeline)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("telemetry_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        return self.validator.validate_all(self.events, self.groups)

    def ingest_raw_event(self, raw_data: Dict[str, Any], vendor: str) -> CanonicalTelemetry:
        """Ingest, normalize, extract entities, and register a raw system event."""
        # 1. Normalize
        event = self.normalizer.normalize_event(raw_data, vendor)
        self.events[event.id.lower()] = event

        # 2. Extract Entities
        ents = self.entity_resolver.extract_entities(event)
        for ent in ents:
            self.entities[ent.identity.lower()] = ent

        # 3. Rebuild Timeline & Correlations dynamically
        event_list = list(self.events.values())
        self.timeline = self.timeline_builder.build_timeline(event_list)
        self.groups = self.correlation_engine.correlate_events(event_list)

        # Refresh Query & Stats objects reference binds
        self.query_service.events = self.events
        self.query_service.entities = self.entities
        self.query_service.timeline = self.timeline
        self.query_service.groups = self.groups

        self.stats_service.events = self.events
        self.stats_service.entities = self.entities
        self.stats_service.timeline = self.timeline
        self.stats_service.groups = self.groups

        self.exporter.events = self.events
        self.exporter.timeline = self.timeline

        return event

    # Exporters
    def export_json(self, data_type: str = "events") -> str:
        return self.exporter.export_json(data_type)

    def export_yaml(self, data_type: str = "events") -> str:
        return self.exporter.export_yaml(data_type)

    def export_csv(self, data_type: str = "events") -> str:
        return self.exporter.export_csv(data_type)

    def export_markdown(self) -> str:
        return self.exporter.export_markdown()
