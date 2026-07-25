"""
GhostRoute — STIX 2.1 Mapper
===============================
Translates threat intelligence records, actors, campaigns, and relationships
to/from STIX 2.1 compliant JSON representation.
"""

from __future__ import annotations

import uuid
from datetime import datetime, UTC
from typing import Any, Dict, List, Tuple
from threat_intelligence.models import ThreatIndicator, ThreatActor, Campaign, MalwareFamily, IOCRelationship, ThreatIntelRecord


class STIXMapper:
    """
    Handles translation between GhostRoute internal models and STIX 2.1 specifications.
    """

    def to_stix_bundle(
        self,
        records: List[ThreatIntelRecord],
        actors: List[ThreatActor],
        campaigns: List[Campaign],
        malware: List[MalwareFamily],
        relationships: List[IOCRelationship]
    ) -> Dict[str, Any]:
        """Convert intelligence database lists into a single STIX 2.1 Bundle."""
        stix_objects = []
        now = datetime.now(UTC).isoformat() + "Z"

        # 1. Map Indicators
        for rec in records:
            ind = rec.indicator
            pattern = self._get_stix_pattern(ind.ioc_type, ind.ioc_value)
            stix_objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind.id,
                "created": ind.first_seen or now,
                "modified": ind.last_updated or now,
                "name": f"Indicator for {ind.ioc_value}",
                "description": f"Risk Score: {ind.risk_score}, Source: {', '.join(ind.source_providers)}",
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": ind.first_seen or now,
                "confidence": int(ind.confidence),
                "labels": ind.tags,
            })

        # 2. Map Actors
        for actor in actors:
            stix_objects.append({
                "type": "threat-actor",
                "spec_version": "2.1",
                "id": actor.id,
                "created": actor.first_seen or now,
                "modified": actor.last_seen or now,
                "name": actor.name,
                "description": actor.description,
                "aliases": actor.aliases,
            })

        # 3. Map Campaigns
        for camp in campaigns:
            stix_objects.append({
                "type": "campaign",
                "spec_version": "2.1",
                "id": camp.id,
                "created": camp.first_seen or now,
                "modified": camp.last_seen or now,
                "name": camp.name,
                "description": camp.description,
                "aliases": camp.aliases,
            })

        # 4. Map Malware
        for mal in malware:
            stix_objects.append({
                "type": "malware",
                "spec_version": "2.1",
                "id": mal.id,
                "created": now,
                "modified": now,
                "name": mal.name,
                "description": mal.description,
                "is_family": True,
                "aliases": mal.aliases,
            })

        # 5. Map Relationships
        for rel in relationships:
            stix_objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel.id,
                "created": now,
                "modified": now,
                "source_ref": rel.source_ref,
                "target_ref": rel.target_ref,
                "relationship_type": rel.relationship_type,
                "description": rel.description,
            })

        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": stix_objects
        }

    def from_stix_bundle(
        self,
        bundle: Dict[str, Any]
    ) -> Tuple[List[ThreatIndicator], List[ThreatActor], List[Campaign], List[MalwareFamily], List[IOCRelationship]]:
        """Deconstruct a STIX 2.1 Bundle into standard GhostRoute models."""
        indicators = []
        actors = []
        campaigns = []
        malware = []
        relationships = []

        now = datetime.now(UTC).isoformat()

        for obj in bundle.get("objects", []):
            t = obj.get("type")
            if not t:
                continue

            if t == "indicator":
                # Extract value from STIX pattern (e.g. "[ipv4-addr:value = '1.2.3.4']")
                pattern = obj.get("pattern", "")
                ioc_value, ioc_type = self._parse_stix_pattern(pattern)
                if not ioc_value:
                    ioc_value = obj.get("name", "").replace("Indicator for ", "")
                    ioc_type = "Domain"
                
                indicators.append(
                    ThreatIndicator(
                        id=obj.get("id"),
                        ioc_type=ioc_type,
                        ioc_value=ioc_value,
                        confidence=float(obj.get("confidence", 50.0)),
                        risk_score=50.0,  # Baseline default
                        source_providers=["stix_import"],
                        first_seen=obj.get("created", now),
                        last_seen=obj.get("modified", now),
                        last_updated=now,
                        tags=obj.get("labels", []),
                        original_id=obj.get("id"),
                    )
                )

            elif t == "threat-actor":
                actors.append(
                    ThreatActor(
                        id=obj.get("id"),
                        name=obj.get("name", "Unknown Actor"),
                        description=obj.get("description"),
                        aliases=obj.get("aliases", []),
                        techniques=[],
                        first_seen=obj.get("created"),
                        last_seen=obj.get("modified"),
                    )
                )

            elif t == "campaign":
                campaigns.append(
                    Campaign(
                        id=obj.get("id"),
                        name=obj.get("name", "Unknown Campaign"),
                        description=obj.get("description"),
                        aliases=obj.get("aliases", []),
                        techniques=[],
                        first_seen=obj.get("created"),
                        last_seen=obj.get("modified"),
                    )
                )

            elif t == "malware":
                malware.append(
                    MalwareFamily(
                        id=obj.get("id"),
                        name=obj.get("name", "Unknown Malware"),
                        description=obj.get("description"),
                        aliases=obj.get("aliases", []),
                        techniques=[],
                    )
                )

            elif t == "relationship":
                relationships.append(
                    IOCRelationship(
                        id=obj.get("id"),
                        source_ref=obj.get("source_ref"),
                        target_ref=obj.get("target_ref"),
                        relationship_type=obj.get("relationship_type"),
                        description=obj.get("description"),
                    )
                )

        return indicators, actors, campaigns, malware, relationships

    def _get_stix_pattern(self, ioc_type: str, value: str) -> str:
        """Map generic IOC types to standard STIX 2.1 patterns."""
        t = ioc_type.upper()
        if t in ("IPV4", "IP"):
            return f"[ipv4-addr:value = '{value}']"
        if t == "IPV6":
            return f"[ipv6-addr:value = '{value}']"
        if t == "DOMAIN":
            return f"[domain-name:value = '{value}']"
        if t == "URL":
            return f"[url:value = '{value}']"
        if t == "EMAIL":
            return f"[email-addr:value = '{value}']"
        if t in ("MD5", "SHA1", "SHA256", "HASH"):
            # Check hash length for specific algorithm pattern
            if len(value) == 32:
                return f"[file:hashes.md5 = '{value}']"
            elif len(value) == 40:
                return f"[file:hashes.sha1 = '{value}']"
            return f"[file:hashes.sha256 = '{value}']"
        return f"[observable-object:value = '{value}']"

    def _parse_stix_pattern(self, pattern: str) -> Tuple[str, str]:
        """Simple extractor for common STIX pattern values."""
        # Example pattern: [ipv4-addr:value = '192.0.2.1']
        match = re.search(r"([\w-]+):[\w.]+ = '([^']+)'", pattern)
        if match:
            stix_type, value = match.groups()
            if stix_type == "ipv4-addr":
                return value, "IPv4"
            if stix_type == "ipv6-addr":
                return value, "IPv6"
            if stix_type == "domain-name":
                return value, "Domain"
            if stix_type == "url":
                return value, "URL"
            if stix_type == "email-addr":
                return value, "Email"
            if stix_type == "file":
                return value, "Hash"
        return "", ""
import re
