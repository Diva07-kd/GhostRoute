"""
GhostRoute — Incident Data Exporter
======================================
Serializes Incidents and Cases into HTML, Markdown, JSON, and PDF-ready structures.
"""

from __future__ import annotations

import json
from typing import Dict, Any
from incident_builder.models import Incident
from incident_builder.report_generator import IncidentReportGenerator


class IncidentExporter:
    """
    Handles report generation exports for analysts, archives, and SIEMs.
    """

    def __init__(self) -> None:
        self.report_generator = IncidentReportGenerator()

    def export_json(self, incident: Incident) -> str:
        """Serialize incident to standard JSON."""
        return incident.model_dump_json(indent=2)

    def export_markdown(self, incident: Incident) -> str:
        """Serialize incident to a formatted Markdown report."""
        exec_rep = self.report_generator.generate_executive_summary(incident)
        tech_rep = self.report_generator.generate_technical_report(incident)
        
        return f"{exec_rep}\n\n{tech_rep}"

    def export_html(self, incident: Incident) -> str:
        """Serialize incident to structured HTML page."""
        return self.report_generator.generate_html_report(incident)

    def export_pdf_ready(self, incident: Incident) -> Dict[str, Any]:
        """Generate structured dictionary containing sections optimized for PDF printers."""
        return {
            "metadata": {
                "id": incident.incident_id,
                "title": incident.title,
                "severity": incident.severity,
                "priority": incident.priority,
                "status": incident.status,
                "start_time": incident.start_time,
                "end_time": incident.end_time,
                "risk_score": incident.risk_score,
                "confidence": incident.confidence
            },
            "root_cause_analysis": {
                "vector": incident.root_cause.initial_access_vector,
                "first_process": incident.root_cause.first_malicious_process,
                "first_user": incident.root_cause.first_compromised_user,
                "first_host": incident.root_cause.first_compromised_host,
                "first_detection": incident.root_cause.first_detection,
                "confidence": incident.root_cause.confidence_score
            },
            "blast_radius": {
                "hosts": incident.blast_radius.affected_hosts,
                "users": incident.blast_radius.affected_users,
                "services": incident.blast_radius.affected_services,
                "domains": incident.blast_radius.affected_domains,
                "segments": incident.blast_radius.affected_network_segments
            },
            "timeline": [
                {"timestamp": t.timestamp, "event_id": t.event_id, "description": t.description}
                for t in incident.timeline
            ],
            "containment_recommendations": [
                {"action_type": c.action_type, "target": c.target, "description": c.description, "priority": c.priority}
                for c in incident.containment_recommendations
            ],
            "remediation_recommendations": [
                {"action_type": r.action_type, "target": r.target, "description": r.description, "priority": r.priority}
                for r in incident.remediation_recommendations
            ]
        }
