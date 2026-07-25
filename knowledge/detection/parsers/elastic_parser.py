"""
GhostRoute — Elastic Rule Parser
"""

from __future__ import annotations

from typing import Dict, Any


class ElasticParser:
    """
    Parses Elastic Endpoint TOML/YAML detection rules.
    """

    def parse(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        rule_data = raw.get("rule", {})
        authors = rule_data.get("author", [])
        author_str = ", ".join(authors) if isinstance(authors, list) else str(authors)
        
        return {
            "id": rule_data.get("id", ""),
            "title": rule_data.get("name", ""),
            "description": rule_data.get("description", ""),
            "author": author_str,
            "provider": "Elastic",
            "version": rule_data.get("version", "1.0.0"),
            "status": rule_data.get("status", "stable"),
            "severity": rule_data.get("severity", "medium"),
            "tags": rule_data.get("tags", []),
            "references": rule_data.get("references", []),
            "detection_logic": rule_data.get("query", ""),
            "false_positives": rule_data.get("false_positives", []),
            "raw": raw
        }
