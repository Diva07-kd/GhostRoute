"""
GhostRoute — Incident Merger
==============================
Handles deduplication and merging of multiple incidents sharing identical assets.
"""

from __future__ import annotations

import uuid
from typing import List
from incident_builder.models import Incident, EvidenceItem, IncidentTimelineEvent


class IncidentMerger:
    """
    Combines overlapping incident findings into a single consolidated investigation record.
    """

    def should_merge(self, inc1: Incident, inc2: Incident) -> bool:
        """Decide if two incidents should be merged based on host/user overlaps."""
        assets1 = set(inc1.blast_radius.affected_hosts + inc1.blast_radius.affected_users)
        assets2 = set(inc2.blast_radius.affected_hosts + inc2.blast_radius.affected_users)
        
        # If there is any overlap in compromised systems/accounts, they should be merged
        if assets1.intersection(assets2):
            return True
        return False

    def merge_incidents(self, inc1: Incident, inc2: Incident) -> Incident:
        """Merge two incidents into a single unified Incident object."""
        # 1. Merge timelines and sort chronologically
        timeline_map = {t.event_id: t for t in inc1.timeline + inc2.timeline}
        merged_timeline = sorted(list(timeline_map.values()), key=lambda x: x.timestamp)

        # 2. Merge evidence items
        evidence_map = {e.evidence_id: e for e in inc1.evidence + inc2.evidence}
        merged_evidence = list(evidence_map.values())

        # 3. Merge containment & remediation recommendations
        cont_map = {(c.action_type, c.target): c for c in inc1.containment_recommendations + inc2.containment_recommendations}
        merged_cont = list(cont_map.values())

        rem_map = {(r.action_type, r.target): r for r in inc1.remediation_recommendations + inc2.remediation_recommendations}
        merged_rem = list(rem_map.values())

        # 4. Merge metadata attributes
        threat_actors = sorted(list(set(inc1.threat_actors + inc2.threat_actors)))
        campaigns = sorted(list(set(inc1.campaigns + inc2.campaigns)))
        malware = sorted(list(set(inc1.malware_families + inc2.malware_families)))
        techniques = sorted(list(set(inc1.techniques + inc2.techniques)))

        # 5. Severity hierarchy mapping
        sev_ranks = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        pri_ranks = {"immediate": 4, "high": 3, "medium": 2, "low": 1}

        # Keep higher severity/priority
        s1 = sev_ranks.get(inc1.severity, 1)
        s2 = sev_ranks.get(inc2.severity, 1)
        severity = inc1.severity if s1 >= s2 else inc2.severity

        p1 = pri_ranks.get(inc1.priority, 1)
        p2 = pri_ranks.get(inc2.priority, 1)
        priority = inc1.priority if p1 >= p2 else inc2.priority

        # Composite risk rating
        risk_score = max(inc1.risk_score, inc2.risk_score)

        # Start and end times
        start_time = min(inc1.start_time, inc2.start_time)
        end_time = max(inc1.end_time, inc2.end_time)

        # 6. Combined blast radius values
        hosts = sorted(list(set(inc1.blast_radius.affected_hosts + inc2.blast_radius.affected_hosts)))
        users = sorted(list(set(inc1.blast_radius.affected_users + inc2.blast_radius.affected_users)))
        creds = sorted(list(set(inc1.blast_radius.affected_credentials + inc2.blast_radius.affected_credentials)))
        services = sorted(list(set(inc1.blast_radius.affected_services + inc2.blast_radius.affected_services)))
        domains = sorted(list(set(inc1.blast_radius.affected_domains + inc2.blast_radius.affected_domains)))
        segments = sorted(list(set(inc1.blast_radius.affected_network_segments + inc2.blast_radius.affected_network_segments)))

        # Merge AffectedAsset lists by asset_id
        assets_map = {a.asset_id: a for a in inc1.blast_radius.affected_assets + inc2.blast_radius.affected_assets}
        merged_assets = list(assets_map.values())

        from incident_builder.models import BlastRadius
        blast_radius = BlastRadius(
            affected_hosts=hosts,
            affected_users=users,
            affected_credentials=creds,
            affected_services=services,
            affected_domains=domains,
            affected_network_segments=segments,
            affected_assets=merged_assets
        )

        return Incident(
            incident_id=inc1.incident_id,
            title=f"Merged: {inc1.title}",
            severity=severity,
            priority=priority,
            status="new",
            start_time=start_time,
            end_time=end_time,
            root_cause=inc1.root_cause, # Keep the earlier root cause
            blast_radius=blast_radius,
            threat_actors=threat_actors,
            campaigns=campaigns,
            malware_families=malware,
            techniques=techniques,
            evidence=merged_evidence,
            timeline=merged_timeline,
            attack_chains=inc1.attack_chains + inc2.attack_chains,
            risk_score=risk_score,
            confidence=max(inc1.confidence, inc2.confidence),
            containment_recommendations=merged_cont,
            remediation_recommendations=merged_rem
        )
