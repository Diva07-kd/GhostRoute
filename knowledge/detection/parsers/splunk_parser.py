"""
GhostRoute — Splunk Rule Parser
"""

from __future__ import annotations

from typing import Dict, Any


class SplunkParser:
    """
    Parses Splunk security content detections.
    """

    def parse(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        tags = raw.get("tags", {})
        mitre_ids = tags.get("mitre_attack_id", [])
        tactics = tags.get("tactic", [])
        
        tag_list = ["Splunk"]
        for mid in mitre_ids:
            tag_list.append(f"attack.{mid.lower()}")
        for tac in tactics:
            tag_list.append(f"attack.{tac.lower().replace(' ', '_')}")

        return {
            "id": raw.get("id", ""),
            "title": raw.get("name", ""),
            "description": raw.get("description", ""),
            "author": raw.get("author"),
            "provider": "Splunk",
            "version": raw.get("version", "1.0.0"),
            "status": raw.get("status", "production"),
            "severity": raw.get("severity", "medium"),
            "tags": tag_list,
            "references": raw.get("references", []),
            "detection_logic": raw.get("search", ""),
            "raw": raw
        }
