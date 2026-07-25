"""
GhostRoute — IOC Matching Engine
===================================
Scans observed entities and event fields against registered threat indicators.
"""

from __future__ import annotations

import uuid
from typing import Dict, List
from threat_intelligence.models import ThreatEvidence, ThreatIntelRecord, ThreatIndicator
from telemetry.models import CanonicalTelemetry


class IOCMatcher:
    """
    Scans runtime execution telemetry for indicators of compromise (IOCs) and correlates them.
    """

    def match_event(
        self,
        event: CanonicalTelemetry,
        records: Dict[str, ThreatIntelRecord]
    ) -> List[ThreatEvidence]:
        """Scan event fields (IPs, Hashes, Domains, URLs) for matches in ThreatIntel records."""
        evidence: List[ThreatEvidence] = []

        # List of fields on CanonicalTelemetry we check
        fields_to_check = {
            "source_ip": "IPv4",
            "dest_ip": "IPv4",
            "hash_value": "Hash",
            "process_path": "Process",
            "process_name": "Process",
        }
        
        # Check domain & url if they are stored in extra or canonical fields
        # Note: Phase 20 updated models.py to include domain/url as custom attributes
        val_map = {}
        for field, ioc_type in fields_to_check.items():
            val = getattr(event, field, None)
            if val:
                val_map[str(val).lower().strip()] = ioc_type

        # Also check extra/custom attributes
        for extra_key in ("domain", "url", "destination_host", "dst_host", "registry_path", "service_name"):
            val = getattr(event, extra_key, None)
            if not val and hasattr(event, "extra") and isinstance(event.extra, dict):
                val = event.extra.get(extra_key)
            if val:
                val_map[str(val).lower().strip()] = extra_key


        # Compare values against record catalog keys
        for val, ioc_type in val_map.items():
            # Check direct match
            record = records.get(val)
            if record:
                ind = record.indicator
                evidence.append(
                    ThreatEvidence(
                        id=str(uuid.uuid4()),
                        indicator_id=ind.id,
                        entity_id=f"entity:{val}",
                        evidence_type="telemetry",
                        timestamp=event.timestamp,
                        details={
                            "event_id": event.id,
                            "vendor": event.vendor_source,
                            "match_value": val,
                            "ioc_type": ind.ioc_type,
                            "risk_score": ind.risk_score,
                            "confidence": ind.confidence,
                            "tags": ind.tags,
                            "related_techniques": ind.related_techniques,
                        }
                    )
                )

        return evidence

    def match_detections(
        self,
        detections: List[Any],
        records: Dict[str, ThreatIntelRecord]
    ) -> List[ThreatEvidence]:
        """Scan triggered Canonical Detections against threat indicator techniques."""
        evidence: List[ThreatEvidence] = []

        for det in detections:
            # Match detection techniques
            det_id = getattr(det, "id", getattr(det, "event_id", ""))
            techniques = getattr(det, "techniques", getattr(det, "mapped_techniques", []))
            
            for tech in techniques:
                # Find if any indicator has this technique linked
                for record in records.values():
                    ind = record.indicator
                    if tech in ind.related_techniques:
                        evidence.append(
                            ThreatEvidence(
                                id=str(uuid.uuid4()),
                                indicator_id=ind.id,
                                entity_id=f"detection:{det_id}",
                                evidence_type="detection",
                                timestamp=getattr(det, "timestamp", ""),
                                details={
                                    "detection_id": det_id,
                                    "matched_technique": tech,
                                    "indicator_value": ind.ioc_value,
                                    "risk_score": ind.risk_score,
                                }
                            )
                        )

        return evidence
