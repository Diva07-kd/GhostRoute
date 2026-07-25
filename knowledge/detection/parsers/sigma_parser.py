"""
GhostRoute — SigmaHQ Rule Parser
"""

from __future__ import annotations

from typing import Dict, Any


class SigmaParser:
    """
    Parses raw Sigma rules.
    """

    def parse(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": raw.get("id", ""),
            "title": raw.get("title", ""),
            "description": raw.get("description", ""),
            "author": raw.get("author"),
            "provider": "SigmaHQ",
            "version": raw.get("version", "1.0.0"),
            "status": raw.get("status", "experimental"),
            "severity": raw.get("level", "medium"),
            "level": raw.get("level"),
            "tags": raw.get("tags", []),
            "references": raw.get("references", []),
            "detection_logic": str(raw.get("detection", {})),
            "logsource": raw.get("logsource", {}),
            "false_positives": raw.get("falsepositives", []),
            "fields": raw.get("fields", []),
            "raw": raw
        }
