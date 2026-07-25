"""
GhostRoute — Telemetry Relationship Engine
============================================
Indexes and registers linkages between telemetry events, canonical detections,
attack techniques, OSSEM fields, and resolved entities.
"""

from __future__ import annotations

from typing import Dict, List, Set
from telemetry.models import CanonicalTelemetry, EntityReference


class TelemetryRelationshipBuilder:
    """
    Bidirectional relationship index manager for telemetry events.
    """

    def __init__(self) -> None:
        self._event_to_techniques: Dict[str, Set[str]] = {}
        self._technique_to_events: Dict[str, Set[str]] = {}

        self._event_to_entities: Dict[str, List[EntityReference]] = {}
        self._entity_to_events: Dict[str, Set[str]] = {}

        self._event_to_detections: Dict[str, str] = {}
        self._detection_to_events: Dict[str, Set[str]] = {}

    def register_event_relationships(self, event: CanonicalTelemetry, entities: List[EntityReference]) -> None:
        eid = event.id.lower()

        # 1. ATT&CK Techniques
        techs = {t.upper() for t in event.mapped_techniques}
        self._event_to_techniques[eid] = techs
        for t in techs:
            self._technique_to_events.setdefault(t, set()).add(eid)

        # 2. Entities
        self._event_to_entities[eid] = entities
        for ent in entities:
            self._entity_to_events.setdefault(ent.identity, set()).add(eid)

        # 3. Canonical Detection
        if event.mapped_canonical_detection:
            det_id = event.mapped_canonical_detection.lower()
            self._event_to_detections[eid] = det_id
            self._detection_to_events.setdefault(det_id, set()).add(eid)

    def get_techniques(self, event_id: str) -> List[str]:
        return sorted(list(self._event_to_techniques.get(event_id.lower(), set())))

    def get_events_for_technique(self, technique_id: str) -> List[str]:
        return sorted(list(self._technique_to_events.get(technique_id.upper(), set())))

    def get_entities(self, event_id: str) -> List[EntityReference]:
        return self._event_to_entities.get(event_id.lower(), [])

    def get_events_for_entity(self, entity_identity: str) -> List[str]:
        return sorted(list(self._entity_to_events.get(entity_identity, set())))

    def get_detection(self, event_id: str) -> Optional[str]:
        return self._event_to_detections.get(event_id.lower())

    def get_events_for_detection(self, detection_id: str) -> List[str]:
        return sorted(list(self._detection_to_events.get(detection_id.lower(), set())))
