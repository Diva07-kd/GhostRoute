"""
GhostRoute — Microsoft Sentinel Rule Metadata Parser
======================================================
Extracts basic metadata attributes from Microsoft Sentinel YAML/JSON rules.
"""

from __future__ import annotations

from typing import Any, Dict


class SentinelMetadataParser:
    """Parses core metadata attributes of Sentinel rules."""

    def extract_metadata(self, data: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": str(data.get("id", "")),
            "name": str(data.get("name", "Untitled Sentinel Rule")),
            "description": str(data.get("description", "")),
            "version": int(data.get("version", 1)),
            "author": data.get("author"),
            "created": data.get("created"),
            "updated": data.get("updated"),
            "license": data.get("license"),
            "status": str(data.get("status", "experimental")),
            "severity": str(data.get("severity", "medium")),
            "alert_name": data.get("alertDisplayNameFormat"),
            "rule_type": str(data.get("kind", data.get("ruleType", "Scheduled"))),
            "required_connectors": [
                str(c.get("connectorId"))
                for c in data.get("requiredDataConnectors", [])
                if c.get("connectorId")
            ],
            "references": data.get("references", []),
            "false_positives": data.get("falsePositives", []),
            "investigation_guide": data.get("customDetails", {}).get("runbook") or data.get("description"),
            "tags": list(data.get("customDetails", {}).keys()),
        }
