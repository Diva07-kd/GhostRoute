"""
GhostRoute — SOAR Decision Engine
====================================
Coordinates playbook registry and selector logic to determine automated action plans.
"""

from __future__ import annotations

from typing import List, Optional
from soar.models import Playbook
from soar.playbook_registry import PlaybookRegistry
from soar.playbook_selector import PlaybookSelector
from incident_builder.models import Incident


class DecisionEngine:
    """
    Evaluates incidents and resolves playbook selection targets.
    """

    def __init__(self, registry: PlaybookRegistry) -> None:
        self.registry = registry
        self.selector = PlaybookSelector()

    def decide_playbook(self, incident: Incident) -> Optional[Playbook]:
        """Query the registry and select a playbook matching the incident profile."""
        playbooks = self.registry.list_playbooks()
        return self.selector.select_playbook(incident, playbooks)
