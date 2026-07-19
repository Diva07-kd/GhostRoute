"""
GhostRoute — Temporal Feature Extraction (Phase 2)
====================================================
Pure functions operating on a UTC-aware datetime. No entity state, no I/O.
These functions are intentionally stateless so they can be unit-tested with
any datetime value without needing an EntityProfileStore or a full event.

All computations operate on the UTC representation of the timestamp.
This is consistent with Phase 1's canonical schema, which stores all
timestamps as UTC-aware datetimes. Analysts configuring business-hours
offsets should account for their environment's UTC offset separately —
do not convert to local time here, as that would introduce timezone bugs
when events from different geographic sources are merged.

Business-hours window convention
----------------------------------
`business_start` and `business_end` are UTC hours (0–23, inclusive start,
exclusive end). Defaults are 8 and 18 (08:00–17:59 UTC).
These are keyword arguments, not module-level constants, so callers can
configure them per-environment. Phase 2 passes them through from config.
"""

from __future__ import annotations

from datetime import datetime


def hour_of_day(ts: datetime) -> int:
    """
    Return the UTC hour component of a timestamp (0–23).

    Parameters
    ----------
    ts: UTC-aware datetime

    Returns
    -------
    int in [0, 23]
    """
    return ts.hour


def day_of_week(ts: datetime) -> int:
    """
    Return the ISO weekday (0=Monday, 6=Sunday) from a UTC timestamp.

    Uses Python's datetime.weekday() which returns 0 for Monday.
    Phase 3 models may want to one-hot encode this; keeping it as
    an integer preserves that flexibility.

    Parameters
    ----------
    ts: UTC-aware datetime

    Returns
    -------
    int in [0, 6]
    """
    return ts.weekday()


def is_off_hours(
    ts: datetime,
    business_start: int = 8,
    business_end: int = 18,
) -> bool:
    """
    Return True if the event occurred outside the business-hours window.

    The window is [business_start, business_end) in UTC hours.
    Default: 08:00–17:59 UTC (i.e., hour < 8 or hour >= 18 → off-hours).

    WHY configurable, not hardcoded:
      "Business hours" is environment-dependent — a global enterprise has
      different windows than a small domestic office. Hardcoding 9-to-5 ET
      would produce nonsense features for European or APAC entities in the
      same dataset. Pass the appropriate UTC offsets at the featurize layer.

    Parameters
    ----------
    ts: UTC-aware datetime
    business_start: first business hour, inclusive (default 8 = 08:00 UTC)
    business_end: first off-hour after business, exclusive (default 18 = 18:00 UTC)

    Returns
    -------
    bool — True means off-hours (potential anomaly signal)
    """
    h = ts.hour
    return h < business_start or h >= business_end
