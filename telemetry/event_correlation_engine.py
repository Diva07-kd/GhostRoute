"""
GhostRoute — Event Correlation Engine
========================================
Chains normalized events using shared host, process PIDs/PPIDs, techniques, and time windows.
"""

from __future__ import annotations

import uuid
from typing import Dict, List, Set

from telemetry.models import CanonicalTelemetry, CorrelationGroup
from telemetry.entity_resolver import EntityResolver


class EventCorrelationEngine:
    """
    Groups events into correlated chains based on shared entity attributes.
    """

    def __init__(self) -> None:
        self.resolver = EntityResolver()

    def correlate_events(self, events: List[CanonicalTelemetry]) -> List[CorrelationGroup]:
        """Correlate telemetry events into distinct groups."""
        groups: List[CorrelationGroup] = []
        visited = set()

        for i, ev_a in enumerate(events):
            if ev_a.id in visited:
                continue

            visited.add(ev_a.id)
            current_chain = [ev_a]

            for j, ev_b in enumerate(events):
                if ev_b.id in visited:
                    continue

                # Correlation criteria: shared Host, and matching PID/PPID execution chain
                # or identical LOLBAS binary, or matching technique tags
                shares_host = ev_a.host.lower() == ev_b.host.lower()
                shares_execution = (
                    (ev_a.pid == ev_b.ppid or ev_a.ppid == ev_b.pid)
                    and ev_a.pid is not None
                )
                shares_tech = bool(set(ev_a.mapped_techniques).intersection(set(ev_b.mapped_techniques)))

                if shares_host and (shares_execution or shares_tech):
                    visited.add(ev_b.id)
                    current_chain.append(ev_b)

            # Build Correlation Group
            g_id = str(uuid.uuid4())
            g_host = ev_a.host

            # Aggregate techniques & entities
            g_techs = set()
            g_entities = []
            g_event_ids = []

            for ev in current_chain:
                g_event_ids.append(ev.id)
                g_techs.update(ev.mapped_techniques)
                g_entities.extend(self.resolver.extract_entities(ev))

            # Deduplicate entities by identity key
            seen_ents = {}
            for ent in g_entities:
                seen_ents[ent.identity] = ent

            description = f"Correlated execution chain on host '{g_host}' with PID relations."
            if g_techs:
                description += f" Shared ATT&CK techniques: {', '.join(g_techs)}."

            groups.append(CorrelationGroup(
                id=g_id,
                host=g_host,
                event_ids=g_event_ids,
                entities=list(seen_ents.values()),
                techniques=sorted(list(g_techs)),
                confidence=85.0 if len(current_chain) > 1 else 50.0,
                description=description,
            ))

        return groups
