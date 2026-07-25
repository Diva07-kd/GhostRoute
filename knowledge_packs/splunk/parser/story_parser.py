"""
GhostRoute — Splunk Rule Story Parser
=======================================
Parses Analytic Story metadata definitions from Splunk YAML rules or story configurations.
"""

from __future__ import annotations

from typing import Any, Dict, List

from knowledge_packs.splunk.models import SplunkStory


class SplunkStoryParser:
    """Parses Analytic Stories metadata blocks."""

    def parse_stories(self, data: Dict[str, Any]) -> List[str]:
        # Rules typically list Analytic Stories in the tags block
        stories = data.get("tags", {}).get("analytic_story", [])
        if isinstance(stories, str):
            return [stories]
        return list(stories)

    def parse_story_file(self, data: Dict[str, Any]) -> SplunkStory:
        """Parse standalone Analytic Story configuration files."""
        return SplunkStory(
            name=str(data.get("name", "Untitled Story")),
            description=str(data.get("description", "")),
            category=data.get("category", []),
            references=data.get("references", []),
            detection_names=data.get("detections", []),
        )
