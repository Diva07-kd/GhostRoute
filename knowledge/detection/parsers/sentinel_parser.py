"""
GhostRoute — Microsoft Sentinel Rule Parser
"""

from __future__ import annotations

from typing import Dict, Any


class SentinelParser:
    """
    Parses Microsoft Sentinel analytic templates.
    """

    def parse(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        tactics = raw.get("tactics", [])
        techniques = raw.get("relevantTechniques", [])
        
        tag_list = ["Sentinel"]
        for tac in tactics:
            tag_list.append(f"attack.{tac.lower().replace(' ', '_')}")
        for tech in techniques:
            tag_list.append(f"attack.{tech.lower()}")

        return {
            "id": raw.get("id", ""),
            "title": raw.get("name", ""),
            "description": raw.get("description", ""),
            "author": raw.get("author"),
            "provider": "Sentinel",
            "version": raw.get("version", "1.0.0"),
            "status": raw.get("status", "stable"),
            "severity": raw.get("severity", "medium"),
            "tags": tag_list,
            "references": raw.get("references", []),
            "detection_logic": raw.get("query", ""),
            "raw": raw
        }
