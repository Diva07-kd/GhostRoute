"""
GhostRoute — Root Cause Analysis Engine
==========================================
Analyzes chronological paths, detections, and evidence to isolate root cause vectors.
"""

from __future__ import annotations

from typing import Any, List, Dict
from incident_builder.models import RootCauseAnalysis, EvidenceItem
from attack_graph.models import AttackGraph, IncidentCandidate


class RootCauseEngine:
    """
    Isolates initial access points and first compromised resources.
    """

    def analyze_root_cause(
        self,
        candidate: IncidentCandidate,
        graph: AttackGraph,
        evidence_items: List[EvidenceItem]
    ) -> RootCauseAnalysis:
        """Analyze candidates and graph nodes to determine root cause metrics."""
        
        # Default fallbacks
        init_access = "Unknown Entry Point"
        first_proc = "unknown"
        first_user = "unknown"
        first_host = "unknown"
        first_det = "unknown"

        # Check compromised hosts/users in candidate
        if candidate.compromised_hosts:
            first_host = candidate.compromised_hosts[0]
        if candidate.compromised_users:
            first_user = candidate.compromised_users[0]

        # Scan nodes for earliest process and detection
        # Sort processes and detections chronologically if they have timestamp properties
        processes = [n for n in graph.nodes if n.node_type == "Process"]
        detections = [n for n in graph.nodes if n.node_type == "Detection"]

        # Simple timestamp sorting helper
        def get_ts(node):
            return str(node.properties.get("timestamp", "9999-12-31T23:59:59Z"))

        processes.sort(key=get_ts)
        detections.sort(key=get_ts)

        if processes:
            first_proc = processes[0].name
            # Check for initial access techniques
            techs = processes[0].properties.get("techniques", [])
            if techs:
                init_access = f"Initial Access via technique: {techs[0]}"
            else:
                cmd = str(processes[0].properties.get("command_line", "")).lower()
                if "psexec" in cmd or "schtasks" in cmd:
                    init_access = "Execution via Service/Task Spawn"
                else:
                    init_access = f"Execution of process: {processes[0].name}"

        if detections:
            first_det = detections[0].name

        # Calculate confidence
        confidence = 50.0
        if first_host != "unknown":
            confidence += 15.0
        if first_det != "unknown":
            confidence += 15.0
        if evidence_items:
            confidence += 10.0
        confidence = min(confidence, 100.0)

        supporting_evidence_ids = [e.evidence_id for e in evidence_items]

        return RootCauseAnalysis(
            initial_access_vector=init_access,
            first_malicious_process=first_proc,
            first_compromised_user=first_user,
            first_compromised_host=first_host,
            first_detection=first_det,
            supporting_evidence=supporting_evidence_ids,
            confidence_score=confidence
        )
