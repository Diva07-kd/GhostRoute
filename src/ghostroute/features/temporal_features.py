"""
GhostRoute — Temporal Feature Extraction (Phase 2)
====================================================
Pure functions and extractor for temporal/timing interaction behaviors.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ghostroute.schema.canonical_event import CanonicalEvent


def hour_of_day(ts: datetime) -> int:
    return ts.hour


def day_of_week(ts: datetime) -> int:
    return ts.weekday()


def is_off_hours(
    ts: datetime,
    business_start: int = 8,
    business_end: int = 18,
) -> bool:
    h = ts.hour
    return h < business_start or h >= business_end


def extract_temporal_features(
    event: CanonicalEvent,
    store: Any,
    business_start: int = 8,
    business_end: int = 18,
) -> dict[str, Any]:
    """
    Extract temporal features describing timing and authentication behaviors causally.
    """
    ts = event.timestamp
    src = event.src_entity

    h = hour_of_day(ts)
    d = day_of_week(ts)
    off = is_off_hours(ts, business_start, business_end)

    # seconds_since_last_event_for_src_entity
    sec_last = store.get_seconds_since_last(src, ts)

    # Burst count (logons in last 60s)
    logons = store._entity_logon_timestamps.get(src, [])
    burst = sum(1 for t in logons if (ts - t).total_seconds() <= 60.0)

    # Failed/successful login ratios
    failed = store._entity_failed_logins.get(src, 0)
    success = store._entity_successful_logins.get(src, 0)
    total_logins = failed + success
    failed_ratio = failed / total_logins if total_logins > 0 else 0.0
    success_ratio = success / total_logins if total_logins > 0 else 0.0

    # Interarrival time stats
    entity_ts = store._entity_timestamps.get(src, [])
    if len(entity_ts) < 2:
        mean_interarrival = 0.0
        beacon_mean = 0.0
        beacon_std = 0.0
    else:
        diffs = [(entity_ts[k] - entity_ts[k-1]).total_seconds() for k in range(1, len(entity_ts))]
        mean_interarrival = sum(diffs) / len(diffs)
        beacon_mean = mean_interarrival
        if len(diffs) < 2:
            beacon_std = 0.0
        else:
            variance = sum((x - beacon_mean) ** 2 for x in diffs) / len(diffs)
            beacon_std = variance ** 0.5

    # Login frequency (per hour since first logon)
    if not logons:
        login_freq = 0.0
    else:
        span = (ts - logons[0]).total_seconds() / 3600.0
        login_freq = len(logons) / span if span > 0.0 else float(len(logons))

    # User / Host timing
    user_last = store._user_last_seen.get(src)
    time_user = (ts - user_last).total_seconds() if user_last else None

    # Host last seen (source or destination)
    host_last_src = store._host_last_seen.get(src)
    host_last_dst = store._host_last_seen.get(event.dst_entity) if event.dst_entity else None
    if host_last_src and host_last_dst:
        host_last = max(host_last_src, host_last_dst)
    else:
        host_last = host_last_src or host_last_dst
    time_host = (ts - host_last).total_seconds() if host_last else None

    # Lateral move timing
    lat_moves = store._lateral_movement_timestamps
    time_lat = (ts - lat_moves[-1]).total_seconds() if lat_moves else None

    # Rapid re-auth
    rapid = False
    if logons:
        gap = (ts - logons[-1]).total_seconds()
        if gap < 2.0:
            rapid = True

    # Auth entropy
    if len(logons) < 2:
        entropy = 0.0
    else:
        from collections import Counter
        import math
        hours = [t.hour for t in logons]
        c = Counter(hours)
        n = len(logons)
        entropy = -sum((count / n) * math.log2(count / n) for count in c.values())

    return {
        "hour_of_day": h,
        "day_of_week": d,
        "is_off_hours": off,
        "seconds_since_last_event_for_src_entity": sec_last,
        "authentication_burst_count": burst,
        "failed_login_ratio": failed_ratio,
        "successful_login_ratio": success_ratio,
        "mean_interarrival_time": mean_interarrival,
        "login_frequency": login_freq,
        "beacon_interval_mean": beacon_mean,
        "beacon_interval_std": beacon_std,
        "time_since_last_same_user": time_user,
        "time_since_last_same_host": time_host,
        "time_since_last_lateral_move": time_lat,
        "rapid_reauthentication": rapid,
        "authentication_entropy": entropy,
    }
