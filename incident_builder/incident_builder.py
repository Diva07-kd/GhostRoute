"""
GhostRoute — Incident Builder
===============================
Consolidates timeline logs, evidence signals, attack graphs, and attributions
into unified, structured Incident objects.
"""

from __future__ import annotations

import datetime
from typing import Any, List, Dict
from incident_builder.models import Incident, RootCauseAnalysis, BlastRadius, IncidentTimelineEvent, EvidenceItem
from incident_builder.evidence_collector import EvidenceCollector
from incident_builder.timeline_builder import IncidentTimelineBuilder
from incident_builder.root_cause_engine import RootCauseEngine
from incident_builder.blast_radius import BlastRadiusEngine
from incident_builder.recommendation_engine import RecommendationEngine
from incident_builder.severity_engine import SeverityEngine
from incident_builder.risk_summary import RiskSummaryEngine
from attack_graph.models import AttackGraph, AttackChain, IncidentCandidate, AttackPath


class IncidentBuilder:
    """
    Orchestrates components to build structured, high-fidelity security incidents.
    """

    def __init__(self) -> None:
        self.evidence_collector = EvidenceCollector()
        self.timeline_builder = IncidentTimelineBuilder()
        self.root_cause_engine = RootCauseEngine()
        self.blast_radius_engine = BlastRadiusEngine()
        self.recommendation_engine = RecommendationEngine()
        self.severity_engine = SeverityEngine()
        self.risk_summary_engine = RiskSummaryEngine()

    def build_incident(
        self,
        events: List[Any],
        detections: List[Any],
        evidence: List[Any],
        attack_graph: AttackGraph,
        chains: List[AttackChain],
        candidates: List[IncidentCandidate]
    ) -> Incident:
        """Compile incident metadata from events, graph traversals, and forensic evidence."""
        # 1. Compile evidence items & timeline
        evidence_items = self.evidence_collector.collect_evidence(detections, evidence)
        timeline = self.timeline_builder.build_timeline(events, detections)

        # 2. Extract start and end times
        start_time = timeline[0].timestamp if timeline else str(datetime.datetime.now(datetime.UTC).isoformat())
        end_time = timeline[-1].timestamp if timeline else start_time

        # 3. Calculate Blast Radius
        blast_radius = self.blast_radius_engine.calculate_blast_radius(attack_graph)

        # 4. Determine Root Cause Analysis
        # Ensure we have a valid incident candidate seed
        if not candidates:
            # Construct a minimal candidate if list is empty
            candidate = IncidentCandidate(
                score=50.0,
                attack_chains=chains,
                compromised_hosts=blast_radius.affected_hosts,
                compromised_users=blast_radius.affected_users,
                root_cause="Initiated on observed telemetry hosts."
            )
        else:
            candidate = candidates[0]

        root_cause = self.root_cause_engine.analyze_root_cause(candidate, attack_graph, evidence_items)

        # 5. Extract CTI Attributions
        threat_actors = sorted(list({n.name for n in attack_graph.nodes if n.node_type == "Threat Actor"}))
        campaigns = sorted(list({n.name for n in attack_graph.nodes if n.node_type == "Campaign"}))
        malware_families = sorted(list({n.name for n in attack_graph.nodes if n.node_type == "Malware"}))

        # 6. Extract ATT&CK Techniques
        techniques_set = set()
        for node in attack_graph.nodes:
            techs = node.properties.get("techniques", [])
            for t in techs:
                techniques_set.add(t)
        techniques = sorted(list(techniques_set))

        # 7. Generate Recommendations
        containment, remediation = self.recommendation_engine.generate_recommendations(attack_graph)

        # 8. Compute Severity & Risk Score
        paths = []
        for chain in chains:
            paths.extend(chain.paths)
        max_path_risk = max([p.risk_score for p in paths] if paths else [candidate.score])

        severity, priority, risk_score = self.severity_engine.calculate_severity_and_risk(
            blast_radius.affected_assets,
            max_path_risk
        )


        # 9. Generate Title & Risk Description
        title = self.risk_summary_engine.get_summary_title(
            threat_actors,
            malware_families,
            techniques,
            blast_radius.affected_hosts
        )

        # Serialize attack chains to dictionary configurations
        serialized_chains = []
        for chain in chains:
            serialized_chains.append(chain.model_dump())

        # Overall confidence score
        confidence = 50.0
        if timeline:
            confidence += 15.0
        if evidence_items:
            confidence += 15.0
        if len(detections) > 0:
            confidence += 20.0
        confidence = min(confidence, 100.0)

        return Incident(
            title=title,
            severity=severity,
            priority=priority,
            status="new",
            start_time=start_time,
            end_time=end_time,
            root_cause=root_cause,
            blast_radius=blast_radius,
            threat_actors=threat_actors,
            campaigns=campaigns,
            malware_families=malware_families,
            techniques=techniques,
            evidence=evidence_items,
            timeline=timeline,
            attack_chains=serialized_chains,
            risk_score=risk_score,
            confidence=confidence,
            containment_recommendations=containment,
            remediation_recommendations=remediation
        )
