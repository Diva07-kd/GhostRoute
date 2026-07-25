"""
GhostRoute — Telemetry Evidence Builder
==========================================
Constructs evidence models linking telemetry alerts to canonical detections.
"""

from __future__ import annotations

from typing import List

from telemetry.models import CanonicalTelemetry, TelemetryEvidence
from telemetry.entity_resolver import EntityResolver


class EvidenceBuilder:
    """
    Builds structured TelemetryEvidence out of normalized telemetry signals.
    """

    def __init__(self) -> None:
        self.resolver = EntityResolver()

    def build_evidence(self, event: CanonicalTelemetry) -> TelemetryEvidence:
        """Wrap CanonicalTelemetry into TelemetryEvidence."""
        entities = self.resolver.extract_entities(event)
        
        # Calculate a baseline evidence confidence based on presence of detection or technique matches
        confidence = 50.0
        if event.mapped_canonical_detection:
            confidence = 90.0
        elif event.mapped_techniques:
            confidence = 75.0

        return TelemetryEvidence(
            telemetry_source=event.vendor_source,
            timestamp=event.timestamp,
            canonical_event_id=event.id,
            canonical_detection_id=event.mapped_canonical_detection,
            entities=entities,
            techniques=event.mapped_techniques,
            confidence=confidence,
        )
