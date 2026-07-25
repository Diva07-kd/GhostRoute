"""
GhostRoute — Threat Intelligence Validator
============================================
Checks referential integrity, duplicate indicators, broken STIX targets, and technique ID syntax.
"""

from __future__ import annotations

import re
from typing import List, Dict
from threat_intelligence.models import ThreatIntelRecord, ThreatActor, Campaign, MalwareFamily, IOCRelationship


class ThreatIntelValidator:
    """
    Validates structural correctness and logical integrity of Threat Intelligence models.
    """

    TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

    def validate_all(
        self,
        records: Dict[str, ThreatIntelRecord],
        actors: Dict[str, ThreatActor],
        campaigns: Dict[str, Campaign],
        malware: Dict[str, MalwareFamily],
        relationships: List[IOCRelationship],
    ) -> List[str]:
        """Perform exhaustive validation scan over threat datasets and link mappings."""
        errors: List[str] = []

        # 1. Check Duplicate Indicators & field properties
        seen_iocs = set()
        for key, rec in records.items():
            ind = rec.indicator
            val_key = (ind.ioc_type.upper(), ind.ioc_value.lower().strip())
            
            if val_key in seen_iocs:
                errors.append(f"Duplicate indicator found: Type={ind.ioc_type}, Value={ind.ioc_value}")
            seen_iocs.add(val_key)

            if not ind.ioc_type:
                errors.append(f"Indicator {ind.id} is missing ioc_type classification.")

            if ind.confidence < 0.0 or ind.confidence > 100.0:
                errors.append(f"Indicator {ind.id} has invalid confidence value: {ind.confidence}")

            # Check technique ID formats
            for tech in ind.related_techniques:
                if not self.TECHNIQUE_RE.match(tech):
                    errors.append(f"Indicator {ind.id} references malformed technique format: '{tech}'")

        # 2. Check Actor technique references
        for actor in actors.values():
            for tech in actor.techniques:
                if not self.TECHNIQUE_RE.match(tech):
                    errors.append(f"Threat Actor {actor.id} references malformed technique format: '{tech}'")

        # 3. Check Campaign references
        for camp in campaigns.values():
            for tech in camp.techniques:
                if not self.TECHNIQUE_RE.match(tech):
                    errors.append(f"Campaign {camp.id} references malformed technique format: '{tech}'")

        # 4. Check Malware references
        for mal in malware.values():
            for tech in mal.techniques:
                if not self.TECHNIQUE_RE.match(tech):
                    errors.append(f"Malware Family {mal.id} references malformed technique format: '{tech}'")

        # 5. Check Relationship target existences (Broken Links)
        # Create a catalog of all valid IDs
        valid_ids = set()
        for rec in records.values():
            valid_ids.add(rec.indicator.id.lower())
        for actor in actors.values():
            valid_ids.add(actor.id.lower())
        for camp in campaigns.values():
            valid_ids.add(camp.id.lower())
        for mal in malware.values():
            valid_ids.add(mal.id.lower())

        for rel in relationships:
            src = rel.source_ref.lower()
            dst = rel.target_ref.lower()

            # Ignore technique patterns (e.g. attack-pattern--Txxxx) as they don't have explicit node lists
            if not src.startswith("attack-pattern--") and src not in valid_ids:
                errors.append(f"Relationship {rel.id} has broken source reference: '{rel.source_ref}'")
            if not dst.startswith("attack-pattern--") and dst not in valid_ids:
                errors.append(f"Relationship {rel.id} has broken target reference: '{rel.target_ref}'")

        return errors
