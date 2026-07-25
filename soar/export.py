"""
GhostRoute — SOAR Data Exporter
==================================
Formats and serializes playbook execution reports into JSON, Markdown, and HTML templates.
"""

from __future__ import annotations

import json
from typing import Dict, Any, List
from soar.models import PlaybookExecutionPlan, ExecutionResult
from soar.report_generator import SOARReportGenerator


class SOARExporter:
    """
    Handles report generation exports for security audits and ticketing systems.
    """

    def __init__(self) -> None:
        self.report_generator = SOARReportGenerator()

    def export_json(self, report: SOARReport) -> str:
        """Export SOAR report to raw JSON."""
        return report.model_dump_json(indent=2)

    def export_markdown(
        self,
        plan: PlaybookExecutionPlan,
        results: List[ExecutionResult],
        approvals: List[Any],
        failures: List[str],
        rollback_info: Dict[str, Any]
    ) -> str:
        """Export SOAR report to structured Markdown document."""
        return self.report_generator.generate_summary(
            plan=plan,
            results=results,
            approvals=approvals,
            failures=failures,
            rollback_info=rollback_info
        )

    def export_html(
        self,
        plan: PlaybookExecutionPlan,
        results: List[ExecutionResult],
        approvals: List[Any],
        failures: List[str],
        rollback_info: Dict[str, Any]
    ) -> str:
        """Export SOAR report to formatted HTML page."""
        summary = self.export_markdown(plan, results, approvals, failures, rollback_info)
        styled_body = summary.replace("\n", "<br>")
        
        return f"""
        <html>
        <head>
          <title>SOAR Run Summary: {plan.playbook_id}</title>
          <style>
            body {{ font-family: sans-serif; margin: 40px; background-color: #f1f3f5; color: #212529; }}
            h1 {{ color: #228be6; border-bottom: 2px solid #228be6; padding-bottom: 10px; }}
            h2 {{ color: #495057; }}
            .container {{ max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.05); }}
            .status-badge {{ display: inline-block; padding: 5px 10px; border-radius: 4px; font-weight: bold; background-color: #ffd43b; color: #212529; }}
          </style>
        </head>
        <body>
          <div class="container">
            <h1>SOAR Run Summary: {plan.playbook_id}</h1>
            <div class="status-badge">Status: {plan.status.upper()}</div>
            <p>{styled_body}</p>
          </div>
        </body>
        </html>
        """
