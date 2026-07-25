"""
GhostRoute — Incident Statistics Engine
==========================================
Aggregates severity counts, blast radius sizes, and average evidence metrics.
"""

from __future__ import annotations

from typing import List, Dict, Any
from incident_builder.models import Incident


class IncidentStatisticsCompiler:
    """
    Compiles operational case statistics across active investigations.
    """

    def compile_statistics(self, incidents: List[Incident]) -> Dict[str, Any]:
        """Aggregate KPIs and counts over loaded incidents."""
        total_incidents = len(incidents)
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        priority_counts = {"immediate": 0, "high": 0, "medium": 0, "low": 0}
        status_counts = {"new": 0, "in_progress": 0, "resolved": 0, "closed": 0}

        total_hosts = 0
        total_users = 0
        total_evidence = 0
        evidence_confidence_sum = 0.0

        for inc in incidents:
            severity_counts[inc.severity] = severity_counts.get(inc.severity, 0) + 1
            priority_counts[inc.priority] = priority_counts.get(inc.priority, 0) + 1
            status_counts[inc.status] = status_counts.get(inc.status, 0) + 1

            total_hosts += len(inc.blast_radius.affected_hosts)
            total_users += len(inc.blast_radius.affected_users)

            total_evidence += len(inc.evidence)
            evidence_confidence_sum += sum(e.confidence for e in inc.evidence)

        avg_hosts = total_hosts / total_incidents if total_incidents > 0 else 0.0
        avg_users = total_users / total_incidents if total_incidents > 0 else 0.0
        avg_evidence_confidence = evidence_confidence_sum / total_evidence if total_evidence > 0 else 0.0

        return {
            "incident_statistics": {
                "total_incidents": total_incidents,
                "severities": severity_counts,
                "priorities": priority_counts,
                "statuses": status_counts
            },
            "blast_radius_statistics": {
                "average_affected_hosts": avg_hosts,
                "average_compromised_users": avg_users
            },
            "evidence_statistics": {
                "total_evidence_count": total_evidence,
                "average_confidence": avg_evidence_confidence
            }
        }
