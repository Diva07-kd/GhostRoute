"""
GhostRoute — Elastic Rule Query Parser
========================================
Parses and standardizes KQL, EQL, and ES|QL queries in Elastic rules.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.elastic.models import ElasticQuery


class ElasticQueryParser:
    """Parses and validates detection query blocks."""

    def parse_query(self, data: Dict[str, Any]) -> ElasticQuery:
        query_text = str(data.get("query", ""))
        rule_type = str(data.get("type", "query")).lower()

        # Deduce language from rule type or language field
        language = "kql"
        if rule_type == "eql":
            language = "eql"
        elif rule_type == "esql" or "esql" in query_text.lower():
            language = "esql"
        
        # Override language if explicitly provided
        explicit_lang = data.get("language")
        if explicit_lang:
            language = str(explicit_lang).lower()

        return ElasticQuery(
            query=query_text,
            language=language,
        )
