"""
GhostRoute — Splunk Analytic Story Dictionary
================================================
Central index cataloging Splunk Analytic Stories.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.splunk.models import SplunkStory


class StoryDictionary:
    """Catalog database indexing Analytic Stories."""

    def __init__(self) -> None:
        self.stories: Dict[str, SplunkStory] = {}

    def register_story(self, story: SplunkStory) -> None:
        self.stories[story.name.lower()] = story

    def get_story(self, name: str) -> Optional[SplunkStory]:
        return self.stories.get(name.lower())

    def list_all_stories(self) -> List[SplunkStory]:
        return list(self.stories.values())
