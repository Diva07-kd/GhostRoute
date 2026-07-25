"""
GhostRoute — Splunk Rule Metadata Parser
===========================================
Extracts basic metadata attributes from Splunk YAML detection definitions.
"""

from __future__ import annotations

from typing import Any, Dict


class SplunkMetadataParser:
    """Parses core metadata attributes of Splunk rules."""

    def extract_metadata(self, data: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": str(data.get("id", "")),
            "name": str(data.get("name", "Untitled Splunk Rule")),
            "description": str(data.get("description", "")),
            "author": str(data.get("author", "Unknown")),
            "version": int(data.get("version", 1)),
            "created": data.get("date"),
            "updated": data.get("date"),
            "license": data.get("license"),
            "status": str(data.get("status", "experimental")),
            "severity": str(data.get("tags", {}).get("severity", "medium")),
            "references": data.get("references", []),
            "false_positives": data.get("false_positives", []),
            "investigation_guide": data.get("how_to_investigate"),
            "data_models": data.get("tags", {}).get("data_model", []),
            "required_fields": data.get("tags", {}).get("required_fields", []),
            "tags": list(data.get("tags", {}).keys()),
        }
