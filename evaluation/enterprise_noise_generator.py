"""
GhostRoute — Enterprise-Scale Noise Generator
=============================================
Synthesizes high-volume benign enterprise event streams with injected attack vectors.
"""

from __future__ import annotations

import uuid
import random
from datetime import datetime, timedelta, UTC
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from evaluation.synthetic_enterprise import SyntheticEnterprise
from evaluation.attack_injector import AttackInjector


class EnterpriseNoiseGenerator:
    """
    Simulates high-volume enterprise logging with configurable noise profiles.
    """

    def __init__(self, seed: int = 42) -> None:
        random.seed(seed)
        self.enterprise = SyntheticEnterprise()

    def generate_noise_stream(
        self,
        num_events: int,
        attack_ratio: float = 0.001,
        start_time: datetime | None = None,
    ) -> list[CanonicalEvent]:
        if start_time is None:
            start_time = datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC)

        events: list[CanonicalEvent] = []
        curr_time = start_time
        
        # Calculate number of attack injections to reach ratio
        num_attacks = int(num_events * attack_ratio / 4)  # 4 events per injected path
        attack_injections = 0

        # Precompute target size
        while len(events) < num_events:
            # 1. Periodically inject attacks
            if attack_injections < num_attacks and random.random() < 0.005:
                entry = self.enterprise.get_random_host(exclude_dc=True)
                dc = random.choice(self.enterprise.domain_controllers)
                attack_events = AttackInjector.generate_rdp_path(curr_time, entry, dc)
                events.extend(attack_events)
                attack_injections += 1
                curr_time += timedelta(seconds=120)
                continue

            # 2. Otherwise generate random benign corporate event
            event_type = random.choice(list(EventType))
            src = self.enterprise.get_random_host()
            
            # Destination mapping
            dst = None
            if event_type in [EventType.logon, EventType.network_connection]:
                dst = self.enterprise.get_random_host()
                while dst == src:
                    dst = self.enterprise.get_random_host()

            # Random small timestamp progression (e.g. 10ms - 1000ms)
            curr_time += timedelta(milliseconds=random.randint(10, 1000))

            ev = CanonicalEvent(
                event_id=str(uuid.uuid4()),
                timestamp=curr_time,
                source_type="evtx",
                src_entity=src,
                dst_entity=dst,
                event_type=event_type,
                extra={"user": self.enterprise.get_random_user()},
            )
            events.append(ev)

        # Truncate strictly to requested size and sort chronologically
        events = sorted(events[:num_events], key=lambda e: e.timestamp)
        return events
