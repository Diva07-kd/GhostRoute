"""
GhostRoute — Threat Actor Mapper
==================================
Resolves aliases and maps technique links to standardized ThreatActor objects.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from threat_intelligence.models import ThreatActor


class ThreatActorMapper:
    """
    Translates unstructured naming aliases and technique links to Canonical Threat Actors.
    """

    def __init__(self) -> None:
        # Pre-seeded database of common threat actors
        self._actors: Dict[str, ThreatActor] = {
            "apt29": ThreatActor(
                id="threat-actor--APT29",
                name="APT29",
                description="State-sponsored cyber espionage group active since at least 2008, historically associated with Russian intelligence.",
                aliases=["Cozy Bear", "Office Monkeys", "CozyCar", "The Dukes", "NOBELIUM"],
                techniques=["T1078", "T1021.001", "T1059.001"],
                first_seen="2008-01-01",
            ),
            "apt28": ThreatActor(
                id="threat-actor--APT28",
                name="APT28",
                description="Russian military intelligence group operating since at least 2004, specializing in cyber espionage and disruptive operations.",
                aliases=["Fancy Bear", "Sednit", "Sofacy", "Pawn Storm"],
                techniques=["T1003", "T1021.001", "T1059.001"],
                first_seen="2004-01-01",
            ),
            "wizard_spider": ThreatActor(
                id="threat-actor--WizardSpider",
                name="Wizard Spider",
                description="Russia-based cybercriminal group behind Ryuk, Conti, and TrickBot ransomware campaigns.",
                aliases=["Gold Blackburn", "UNC1878"],
                techniques=["T1078", "T1003"],
                first_seen="2018-01-01",
            )
        }

    def resolve_actor(self, alias_or_name: str) -> Optional[ThreatActor]:
        """Resolve a free-form string name to a standard ThreatActor profile."""
        clean = alias_or_name.lower().strip()
        
        # Exact match in keys
        if clean in self._actors:
            return self._actors[clean]

        # Alias match
        for actor in self._actors.values():
            if clean == actor.name.lower():
                return actor
            for alias in actor.aliases:
                if clean == alias.lower():
                    return actor
        return None

    def find_by_technique(self, technique_id: str) -> List[ThreatActor]:
        """Find all registered threat actors that utilize a specific technique."""
        clean_tech = technique_id.strip().upper()
        matched = []
        for actor in self._actors.values():
            if clean_tech in actor.techniques:
                matched.append(actor)
        return matched

    def list_actors(self) -> List[ThreatActor]:
        """List all threat actors in the mapper's database."""
        return list(self._actors.values())
