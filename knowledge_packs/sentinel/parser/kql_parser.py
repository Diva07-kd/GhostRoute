"""
GhostRoute — Microsoft Sentinel Rule KQL Parser
=================================================
Parses and standardizes raw KQL queries from Microsoft Sentinel detection definitions.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.sentinel.models import SentinelQuery


class SentinelKqlParser:
    """Parses and validates KQL query blocks."""

    def parse_query(self, data: Dict[str, Any]) -> SentinelQuery:
        query_text = str(data.get("query", ""))
        query_frequency = data.get("queryFrequency")
        query_period = data.get("queryPeriod")

        return SentinelQuery(
            query=query_text,
            query_frequency=str(query_frequency) if query_frequency is not None else None,
            query_period=str(query_period) if query_period is not None else None,
        )
