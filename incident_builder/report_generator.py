"""
GhostRoute — Forensic Report Generator
=========================================
Generates Executive Summaries, Technical Reports, and HTML layouts.
"""

from __future__ import annotations

from typing import List
from incident_builder.models import Incident


class IncidentReportGenerator:
    """
    Formats incident fields into human-readable investigation documents.
    """

    def generate_executive_summary(self, incident: Incident) -> str:
        """Create a summary suitable for CISOs and management."""
        rc = incident.root_cause
        br = incident.blast_radius
        
        lines = [
            f"# EXECUTIVE INVESTIGATION REPORT: {incident.title}",
            "---",
            f"**Incident ID:** {incident.incident_id}",
            f"**Severity:** {incident.severity.upper()}  |  **Priority:** {incident.priority.upper()}",
            f"**Scope:** {len(br.affected_hosts)} hosts and {len(br.affected_users)} user accounts compromised.",
            "",
            "## 1. Executive Summary",
            f"On {incident.start_time}, security signals identified an active threat compromise chain. "
            f"The initial root cause is assessed as: **{rc.initial_access_vector}** on host `{rc.first_compromised_host}`. "
            f"Risk analysis confirms threat confidence at **{incident.confidence}%** with a composite risk index of **{incident.risk_score:.1f}**.",
            "",
            "## 2. Attributed Threat Context",
            f"* **Threat Actors:** {', '.join(incident.threat_actors) if incident.threat_actors else 'None identified.'}",
            f"* **Associated Malware:** {', '.join(incident.malware_families) if incident.malware_families else 'None identified.'}",
            f"* **Mitre Techniques:** {', '.join(incident.techniques) if incident.techniques else 'None.'}",
            "",
            "## 3. High-Priority Containment Directives",
        ]
        
        for c in incident.containment_recommendations[:3]:
            lines.append(f"- **{c.action_type.upper()}:** {c.description} (Priority: {c.priority})")

        return "\n".join(lines)

    def generate_technical_report(self, incident: Incident) -> str:
        """Create a complete detailed report for security operations analysts."""
        rc = incident.root_cause
        br = incident.blast_radius
        
        lines = [
            f"# TECHNICAL DFIR RESPONSE REPORT: {incident.title}",
            "---",
            f"**Start Time:** {incident.start_time}",
            f"**End Time:** {incident.end_time}",
            f"**Status:** {incident.status.upper()}",
            "",
            "## 1. Root Cause Analysis (RCA)",
            f"* **Initial Access Vector:** {rc.initial_access_vector}",
            f"* **First Process Spawned:** `{rc.first_malicious_process}`",
            f"* **First Compromised Account:** `{rc.first_compromised_user}`",
            f"* **First Compromised Endpoint:** `{rc.first_compromised_host}`",
            f"* **First Detection Alert:** '{rc.first_detection}'",
            f"* **RCA Confidence Score:** {rc.confidence_score}%",
            "",
            "## 2. Chronological Security Timeline",
        ]
        
        for t in incident.timeline:
            lines.append(f"* `[{t.timestamp}]` {t.description} (Event ID: {t.event_id})")

        lines.extend([
            "",
            "## 3. Blast Radius Scope",
            f"* **Compromised Hostnames:** {', '.join(br.affected_hosts)}",
            f"* **Compromised Accounts:** {', '.join(br.affected_users)}",
            f"* **Active Network Segments:** {', '.join(br.affected_network_segments)}",
            f"* **Affected Services:** {', '.join(br.affected_services)}",
            "",
            "## 4. Operational Recovery Plan",
            "### Containment Plan:"
        ])

        for c in incident.containment_recommendations:
            lines.append(f"- `[{c.action_type}]` {c.description}")

        lines.append("### Long-Term Remediation Plan:")
        for r in incident.remediation_recommendations:
            lines.append(f"- `[{r.action_type}]` {r.description}")

        return "\n".join(lines)

    def generate_html_report(self, incident: Incident) -> str:
        """Create a styled HTML page suitable for local dashboard rendering."""
        exec_summary = self.generate_executive_summary(incident).replace("\n", "<br>")
        tech_summary = self.generate_technical_report(incident).replace("\n", "<br>")
        
        return f"""
        <html>
        <head>
          <title>{incident.title}</title>
          <style>
            body {{ font-family: sans-serif; margin: 40px; background-color: #f8f9fa; color: #333; }}
            h1 {{ color: #dc3545; border-bottom: 2px solid #dc3545; padding-bottom: 10px; }}
            h2 {{ color: #495057; }}
            .container {{ max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
            .metadata {{ font-weight: bold; background: #e9ecef; padding: 15px; border-radius: 4px; margin-bottom: 20px; }}
          </style>
        </head>
        <body>
          <div class="container">
            <h1>{incident.title}</h1>
            <div class="metadata">
              Severity: {incident.severity.upper()} | Status: {incident.status.upper()} | Risk Index: {incident.risk_score:.1f}
            </div>
            <h2>Executive Summary</h2>
            <p>{exec_summary}</p>
            <h2>Technical Details</h2>
            <p>{tech_summary}</p>
          </div>
        </body>
        </html>
        """
