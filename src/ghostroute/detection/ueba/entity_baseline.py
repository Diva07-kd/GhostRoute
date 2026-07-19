"""
GhostRoute — Entity Baseline Profiles
=======================================
Maintains a behavioral baseline for each entity (user, host, service account).
Baselines are built from historical events and compared against new activity.

An entity can be a:
  - Username (e.g., "DOMAIN\\alice")
  - Hostname (e.g., "WS-001")
  - Service Account (e.g., "svc_backup$")
  - IP address (e.g., "10.0.0.5")

The EntityBaseline is a rolling statistics tracker — it updates incrementally
without storing raw events, making it memory-efficient for large deployments.

Schema:
  - login_hours: histogram of hour-of-day occurrences (0–23)
  - peer_hosts: set of known destination entities
  - process_names: set of known processes spawned
  - event_type_counts: dict of event_type → count
  - total_events: total events observed
  - first_seen / last_seen: datetime bounds
"""

from __future__ import annotations

import math
import pickle
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import structlog

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)


@dataclass
class EntityProfile:
    """
    Behavioral baseline profile for a single entity (user, host, or service).

    All fields represent aggregated statistics, not raw event lists.
    """

    entity_id: str
    entity_type: str = "unknown"  # "user", "host", "service", "ip"

    # Temporal pattern: login hour histogram (index 0-23)
    login_hour_hist: list[int] = field(default_factory=lambda: [0] * 24)

    # Day of week histogram (0=Monday, 6=Sunday)
    day_of_week_hist: list[int] = field(default_factory=lambda: [0] * 7)

    # Known destination entities
    known_dst_entities: set[str] = field(default_factory=set)

    # Known process names
    known_processes: set[str] = field(default_factory=set)

    # Event type counts
    event_type_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    # Aggregate stats
    total_events: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    alert_count: int = 0  # number of times this entity was flagged

    def update(self, event: "CanonicalEvent") -> None:
        """Update the profile with a new event."""
        ts = event.timestamp
        self.login_hour_hist[ts.hour] += 1
        self.day_of_week_hist[ts.weekday()] += 1

        if event.dst_entity:
            self.known_dst_entities.add(event.dst_entity)
        if event.process_name:
            self.known_processes.add(event.process_name.lower())

        self.event_type_counts[event.event_type] += 1
        self.total_events += 1

        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts

    # ------------------------------------------------------------------
    # Statistical helpers for UEBA scoring
    # ------------------------------------------------------------------

    @property
    def mean_login_hour(self) -> float:
        """Weighted mean login hour (circular mean)."""
        total = sum(self.login_hour_hist)
        if total == 0:
            return 12.0  # default: noon
        # Circular mean using sin/cos to handle 23→0 wraparound
        sin_sum = sum(
            math.sin(2 * math.pi * h / 24) * self.login_hour_hist[h] for h in range(24)
        )
        cos_sum = sum(
            math.cos(2 * math.pi * h / 24) * self.login_hour_hist[h] for h in range(24)
        )
        angle = math.atan2(sin_sum / total, cos_sum / total)
        mean_h = (angle * 24 / (2 * math.pi)) % 24
        return mean_h

    @property
    def login_hour_std(self) -> float:
        """Standard deviation of login hours (circular approximation)."""
        total = sum(self.login_hour_hist)
        if total < 2:
            return 4.0  # high uncertainty with few samples
        mean = self.mean_login_hour
        variance = sum(
            self.login_hour_hist[h] * min((h - mean) ** 2, (h - mean + 24) ** 2, (h - mean - 24) ** 2)
            for h in range(24)
        ) / total
        return max(math.sqrt(variance), 0.5)  # floor at 0.5 hours

    @property
    def typical_days(self) -> set[int]:
        """Set of weekdays the entity is typically active (>5% of activity)."""
        total = sum(self.day_of_week_hist)
        if total == 0:
            return set(range(5))  # default: Mon-Fri
        threshold = total * 0.05
        return {d for d, cnt in enumerate(self.day_of_week_hist) if cnt > threshold}

    def is_new_dst(self, dst_entity: str | None) -> bool:
        """True if destination entity has never been seen before."""
        if dst_entity is None:
            return False
        return dst_entity not in self.known_dst_entities

    def is_new_process(self, process_name: str | None) -> bool:
        """True if process has never been seen for this entity."""
        if process_name is None:
            return False
        return process_name.lower() not in self.known_processes

    def hour_z_score(self, hour: int) -> float:
        """How many standard deviations is this hour from the entity's normal?"""
        std = self.login_hour_std
        mean = self.mean_login_hour
        diff = min(abs(hour - mean), abs(hour - mean + 24), abs(hour - mean - 24))
        return diff / std


class EntityBaseline:
    """
    In-memory store of EntityProfile objects.
    Supports save/load to pickle for persistence across runs.
    """

    def __init__(self) -> None:
        self._profiles: dict[str, EntityProfile] = {}

    def get_or_create(self, entity_id: str, entity_type: str = "unknown") -> EntityProfile:
        """Get existing profile or create a new one."""
        if entity_id not in self._profiles:
            self._profiles[entity_id] = EntityProfile(
                entity_id=entity_id, entity_type=entity_type
            )
        return self._profiles[entity_id]

    def update(self, event: "CanonicalEvent") -> None:
        """Update the profile for the event's src_entity."""
        if not event.src_entity:
            return
        profile = self.get_or_create(event.src_entity)
        profile.update(event)

    def get(self, entity_id: str) -> EntityProfile | None:
        """Get the profile for an entity, or None if unknown."""
        return self._profiles.get(entity_id)

    def build_from_events(self, events: list["CanonicalEvent"]) -> None:
        """Build all profiles from a list of historical events."""
        for event in events:
            self.update(event)
        log.info(
            "ueba_baseline_built",
            n_events=len(events),
            n_entities=len(self._profiles),
        )

    def save(self, path: Path) -> None:
        """Persist all profiles to disk."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(self._profiles, fh)
        log.info("ueba_baseline_saved", path=str(path), n_profiles=len(self._profiles))

    def load(self, path: Path) -> None:
        """Load profiles from disk."""
        with open(path, "rb") as fh:
            self._profiles = pickle.load(fh)
        log.info("ueba_baseline_loaded", path=str(path), n_profiles=len(self._profiles))

    @property
    def entity_count(self) -> int:
        return len(self._profiles)
