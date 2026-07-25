"""
GhostRoute — Splunk Rule SPL Parser
=====================================
Parses and standardizes raw SPL queries from Splunk detection definitions.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.splunk.models import SplunkSearch


class SplunkSplParser:
    """Parses and validates detection query blocks."""

    def parse_search(self, data: Dict[str, Any]) -> SplunkSearch:
        query_text = str(data.get("search", ""))
        earliest_time = data.get("earliest_time")
        latest_time = data.get("latest_time")

        return SplunkSearch(
            query=query_text,
            earliest_time=str(earliest_time) if earliest_time is not None else None,
            latest_time=str(latest_time) if latest_time is not None else None,
        )
