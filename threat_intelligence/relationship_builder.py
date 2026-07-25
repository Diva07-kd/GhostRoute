"""
GhostRoute — Relationship Builder
====================================
Builds associations between Indicators, Threat Actors, Campaigns, Malware,
ATT&CK Techniques, Detections, and Telemetry Evidence.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List
from threat_intelligence.models import IOCRelationship, ThreatIntelRecord, ThreatIndicator, ThreatActor, Campaign, MalwareFamily


class RelationshipBuilder:
    """
    Constructs contextual links across CTI artifacts and observed evidence.
    """

    def build_relationships(
        self,
        records: List[ThreatIntelRecord],
        actor_list: List[ThreatActor],
        campaign_list: List[Campaign],
        malware_list: List[MalwareFamily],
    ) -> List[IOCRelationship]:
        """Aggregate relationships from records and map threat attribution links."""
        relationships: List[IOCRelationship] = []
        seen = set()

        # Add relationships resolved during fusion
        for rec in records:
            for rel in rec.relationships:
                key = (rel.source_ref, rel.target_ref, rel.relationship_type)
                if key not in seen:
                    relationships.append(rel)
                    seen.add(key)

            # Link indicators to MITRE techniques explicitly
            for tech in rec.indicator.related_techniques:
                tech_id = f"attack-pattern--{tech}"
                rel_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{rec.indicator.id}:{tech_id}:uses')}"
                key = (rec.indicator.id, tech_id, "uses")
                if key not in seen:
                    relationships.append(
                        IOCRelationship(
                            id=rel_id,
                            source_ref=rec.indicator.id,
                            target_ref=tech_id,
                            relationship_type="uses",
                            description="Indicator is associated with technique."
                        )
                    )
                    seen.add(key)

        # Link actors to techniques
        for actor in actor_list:
            for tech in actor.techniques:
                tech_id = f"attack-pattern--{tech}"
                rel_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{actor.id}:{tech_id}:uses')}"
                key = (actor.id, tech_id, "uses")
                if key not in seen:
                    relationships.append(
                        IOCRelationship(
                            id=rel_id,
                            source_ref=actor.id,
                            target_ref=tech_id,
                            relationship_type="uses",
                            description="Threat actor utilizes technique."
                        )
                    )
                    seen.add(key)

        # Link campaigns to techniques & actors
        for camp in campaign_list:
            for tech in camp.techniques:
                tech_id = f"attack-pattern--{tech}"
                rel_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{camp.id}:{tech_id}:uses')}"
                key = (camp.id, tech_id, "uses")
                if key not in seen:
                    relationships.append(
                        IOCRelationship(
                            id=rel_id,
                            source_ref=camp.id,
                            target_ref=tech_id,
                            relationship_type="uses",
                            description="Campaign involves technique."
                        )
                    )
                    seen.add(key)

            # Link campaigns to aliases/actors if they match
            for actor in actor_list:
                if actor.name.lower() in [a.lower() for a in camp.aliases] or actor.name.lower() in camp.name.lower():
                    rel_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{camp.id}:{actor.id}:attributed-to')}"
                    key = (camp.id, actor.id, "attributed-to")
                    if key not in seen:
                        relationships.append(
                            IOCRelationship(
                                id=rel_id,
                                source_ref=camp.id,
                                target_ref=actor.id,
                                relationship_type="attributed-to",
                                description="Campaign is attributed to threat actor."
                            )
                        )
                        seen.add(key)

        # Link malware to techniques
        for mal in malware_list:
            for tech in mal.techniques:
                tech_id = f"attack-pattern--{tech}"
                rel_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{mal.id}:{tech_id}:uses')}"
                key = (mal.id, tech_id, "uses")
                if key not in seen:
                    relationships.append(
                        IOCRelationship(
                            id=rel_id,
                            source_ref=mal.id,
                            target_ref=tech_id,
                            relationship_type="uses",
                            description="Malware family utilizes technique."
                        )
                    )
                    seen.add(key)

        return relationships
