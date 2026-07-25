"""
GhostRoute — Canonical Detection Query Service
================================================
Exposes search, autocomplete, and cross-pack lookup filters for unified canonical detections.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from rule_fusion.models import CanonicalDetection


class CanonicalQueryService:
    """
    Search and query API service for fused canonical detections.
    """

    def __init__(self, detections: Dict[str, CanonicalDetection]) -> None:
        self.detections = detections

    def get_detection(self, detection_id: str) -> Optional[CanonicalDetection]:
        return self.detections.get(detection_id.lower())

    def search(self, query: str) -> List[CanonicalDetection]:
        """Search canonical detections by name, description, category, or tactic."""
        results = []
        q = query.lower()
        for det in self.detections.values():
            if (
                q in det.name.lower()
                or q in det.description.lower()
                or q in det.behavior_category.lower()
                or q in det.detection_intent.lower()
                or any(q in t.lower() for t in det.attack_tactics)
            ):
                results.append(det)
        return sorted(results, key=lambda d: d.name)

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return autocomplete suggestions for quick UI search dropdowns."""
        suggestions = []
        q = prefix.lower()
        for det in self.detections.values():
            if det.name.lower().startswith(q) or det.id.lower().startswith(q):
                suggestions.append({
                    "id": det.id,
                    "name": f"Canonical: {det.name[:50]}...",
                    "type": "canonical_detection",
                })
            if len(suggestions) >= 10:
                break
        return suggestions

    def find_by_attack(self, technique_id: str) -> List[CanonicalDetection]:
        results = []
        q = technique_id.upper()
        for det in self.detections.values():
            if any(q == t.upper() for t in det.attack_techniques):
                results.append(det)
        return results

    def find_by_behavior(self, category: str) -> List[CanonicalDetection]:
        results = []
        q = category.lower()
        for det in self.detections.values():
            if q == det.behavior_category.lower():
                results.append(det)
        return results

    def find_by_entity(self, entity_type: str) -> List[CanonicalDetection]:
        results = []
        q = entity_type.lower()
        for det in self.detections.values():
            if any(q == e.lower() for e in det.entities):
                results.append(det)
        return results

    def find_by_lolbas(self, binary_name: str) -> List[CanonicalDetection]:
        results = []
        q = binary_name.lower()
        for det in self.detections.values():
            if any(q in b.lower() for b in det.telemetry.lolbas_binaries):
                results.append(det)
        return results

    def find_by_ossem(self, ossem_field: str) -> List[CanonicalDetection]:
        results = []
        q = ossem_field.lower()
        for det in self.detections.values():
            if any(q == f.lower() for f in det.telemetry.ossem_fields):
                results.append(det)
        return results

    def find_by_event(self, event_id: str) -> List[CanonicalDetection]:
        results = []
        q = event_id.lower()
        for det in self.detections.values():
            if any(q == e.lower() for e in det.telemetry.event_ids):
                results.append(det)
        return results

    def find_by_vendor(self, vendor_name: str) -> List[CanonicalDetection]:
        results = []
        q = vendor_name.lower()
        for det in self.detections.values():
            if any(q == src.vendor.lower() for src in det.sources):
                results.append(det)
        return results

    def find_related(self, detection_id: str) -> List[CanonicalDetection]:
        """Find other canonical detections that share ATT&CK techniques or LOLBAS binaries."""
        target = self.get_detection(detection_id)
        if not target:
            return []

        results = []
        techs = set(target.attack_techniques)
        lolbins = set(target.telemetry.lolbas_binaries)

        for det in self.detections.values():
            if det.id.lower() == detection_id.lower():
                continue

            shares_tech = bool(techs.intersection(set(det.attack_techniques)))
            shares_lolbin = bool(lolbins.intersection(set(det.telemetry.lolbas_binaries)))

            if shares_tech or shares_lolbin:
                results.append(det)

        return results
