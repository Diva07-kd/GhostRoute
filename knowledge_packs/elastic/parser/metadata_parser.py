"""
GhostRoute — Elastic Rule Metadata Parser
===========================================
Extracts basic metadata attributes from Elastic TOML/YAML detection rule definitions.
"""

from __future__ import annotations

from typing import Any, Dict, List


class ElasticMetadataParser:
    """Parses core metadata attributes of Elastic rules."""

    def extract_metadata(self, data: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": str(data.get("rule_id", data.get("id", ""))),
            "name": str(data.get("name", "Untitled Elastic Rule")),
            "description": str(data.get("description", "")),
            "version": int(data.get("version", 1)),
            "revision": int(data.get("revision", 1)),
            "created": data.get("created"),
            "updated": data.get("updated"),
            "author": data.get("author") if isinstance(data.get("author"), list) else [data.get("author")] if data.get("author") else [],
            "license": data.get("license"),
            "severity": str(data.get("severity", "medium")),
            "risk_score": int(data.get("risk_score", 47)),
            "rule_type": str(data.get("type", "query")),
            "status": str(data.get("status", "experimental")),
            "tags": data.get("tags", []),
            "references": data.get("references", []),
            "false_positives": data.get("false_positives", []),
            "investigation_guide": data.get("investigation_guide"),
            "index_patterns": data.get("index", []),
            "required_fields": data.get("required_fields", []),
        }
