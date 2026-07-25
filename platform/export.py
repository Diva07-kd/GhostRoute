"""
GhostRoute — Platform Data Exporter
======================================
Serializes release manifests, notes, configurations, and diagnostics to Markdown, HTML, and JSON.
"""

from __future__ import annotations

import json
from typing import Dict, Any


class PlatformExporter:
    """
    Handles report generation exports for release packages and compliance audits.
    """

    def export_json(self, data: Dict[str, Any]) -> str:
        """Export platform statistics or manifests to raw JSON."""
        return json.dumps(data, indent=2)

    def export_markdown(self, data: Dict[str, Any]) -> str:
        """Export release manifests or diagnostics to structured Markdown report."""
        lines = [
            f"# GHOSTROUTE PLATFORM RELEASE MANIFEST",
            "---",
            f"**Release Version:** {data.get('release_version', '1.0.0')}",
            f"**Build Timestamp:** {data.get('build_timestamp')}",
            "",
            "## 1. Supported Platforms Matrix",
            f"* **Python Required:** {data.get('compatibility_matrix', {}).get('python')}",
            f"* **Compatible OS:** {', '.join(data.get('compatibility_matrix', {}).get('os', []))}",
            "",
            "## 2. Wheel & ZIP Release Artifacts",
        ]
        
        for art in data.get("artifacts", []):
            lines.append(f"- **{art['name']}:** `{art['file']}` (Type: {art['type']})")

        return "\n".join(lines)

    def export_html(self, data: Dict[str, Any]) -> str:
        """Export release manifests or diagnostics to formatted HTML page."""
        summary = self.export_markdown(data)
        styled_body = summary.replace("\n", "<br>")

        return f"""
        <html>
        <head>
          <title>GhostRoute Release Manifest: {data.get('release_version')}</title>
          <style>
            body {{ font-family: sans-serif; margin: 40px; background-color: #f8f9fa; color: #495057; }}
            h1 {{ color: #1c7ed6; border-bottom: 2px solid #1c7ed6; padding-bottom: 10px; }}
            .container {{ max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.05); }}
          </style>
        </head>
        <body>
          <div class="container">
            {styled_body}
          </div>
        </body>
        </html>
        """
