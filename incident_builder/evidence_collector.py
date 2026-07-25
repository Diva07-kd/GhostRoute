"""
GhostRoute — Evidence Collector
=================================
Aggregates alerts, anomalies, and logs into standard EvidenceItem models.
"""

from __future__ import annotations

import uuid
from typing import List, Any
from incident_builder.models import EvidenceItem


class EvidenceCollector:
    """
    Assembles evidence records from raw detections and forensic indicators.
    """

    def collect_evidence(
        self,
        detections: List[Any],
        evidence: List[Any]
    ) -> List[EvidenceItem]:
        """Aggregate detections and forensic evidence into standard models."""
        items: List[EvidenceItem] = []

        # Process standard forensic evidence inputs
        for evd in evidence:
            evd_id = getattr(evd, "id", getattr(evd, "evidence_id", str(uuid.uuid4())))
            evd_source = getattr(evd, "telemetry_source", getattr(evd, "source", "forensics"))
            confidence = float(getattr(evd, "confidence", 50.0))
            
            items.append(
                EvidenceItem(
                    evidence_id=evd_id,
                    source=evd_source,
                    confidence=confidence,
                    description=f"Forensic indicator detected by {evd_source} mapping to ATT&CK: {getattr(evd, 'techniques', [])}",
                    properties={"techniques": list(getattr(evd, "techniques", []))}
                )
            )

        # Process detections as strong correlation evidence
        for det in detections:
            det_id = getattr(det, "id", getattr(det, "event_id", str(uuid.uuid4())))
            det_source = getattr(det, "rule_id", "detection_rule")
            
            items.append(
                EvidenceItem(
                    evidence_id=det_id,
                    source=det_source,
                    confidence=85.0,  # Detections are high confidence
                    description=f"Detection rule match: {getattr(det, 'name', 'Alert')} trigger.",
                    properties={"techniques": list(getattr(det, "techniques", []))}
                )
            )

        return items
