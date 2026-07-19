"""
Unit tests for temporal feature functions.

Tests verify known UTC datetime values produce exact expected outputs.
No entity state, no store — pure function tests.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ghostroute.features.temporal_features import (
    day_of_week,
    hour_of_day,
    is_off_hours,
)


class TestHourOfDay:
    def test_midnight(self):
        ts = datetime(2024, 3, 15, 0, 0, 0, tzinfo=UTC)
        assert hour_of_day(ts) == 0

    def test_noon(self):
        ts = datetime(2024, 3, 15, 12, 30, 0, tzinfo=UTC)
        assert hour_of_day(ts) == 12

    def test_23h(self):
        ts = datetime(2024, 3, 15, 23, 59, 59, tzinfo=UTC)
        assert hour_of_day(ts) == 23

    def test_business_morning(self):
        ts = datetime(2024, 6, 10, 9, 15, 0, tzinfo=UTC)
        assert hour_of_day(ts) == 9

    def test_all_hours(self):
        for h in range(24):
            ts = datetime(2024, 1, 1, h, 0, 0, tzinfo=UTC)
            assert hour_of_day(ts) == h


class TestDayOfWeek:
    def test_monday(self):
        # 2024-03-11 is a Monday
        ts = datetime(2024, 3, 11, 9, 0, 0, tzinfo=UTC)
        assert day_of_week(ts) == 0

    def test_friday(self):
        # 2024-03-15 is a Friday
        ts = datetime(2024, 3, 15, 9, 0, 0, tzinfo=UTC)
        assert day_of_week(ts) == 4

    def test_saturday(self):
        # 2024-03-16 is a Saturday
        ts = datetime(2024, 3, 16, 9, 0, 0, tzinfo=UTC)
        assert day_of_week(ts) == 5

    def test_sunday(self):
        # 2024-03-17 is a Sunday
        ts = datetime(2024, 3, 17, 9, 0, 0, tzinfo=UTC)
        assert day_of_week(ts) == 6

    def test_all_days_of_week(self):
        # 2024-01-01 is a Monday
        for offset, expected_day in enumerate(range(7)):
            from datetime import timedelta

            ts = datetime(2024, 1, 1, 9, 0, 0, tzinfo=UTC) + timedelta(days=offset)
            assert day_of_week(ts) == expected_day


class TestIsOffHours:
    """Default business window: 08:00–17:59 UTC (business_start=8, business_end=18)."""

    def test_midnight_is_off_hours(self):
        ts = datetime(2024, 3, 15, 0, 0, 0, tzinfo=UTC)
        assert is_off_hours(ts) is True

    def test_7am_is_off_hours(self):
        ts = datetime(2024, 3, 15, 7, 59, 59, tzinfo=UTC)
        assert is_off_hours(ts) is True

    def test_8am_is_business_hours(self):
        ts = datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC)
        assert is_off_hours(ts) is False

    def test_noon_is_business_hours(self):
        ts = datetime(2024, 3, 15, 12, 30, 0, tzinfo=UTC)
        assert is_off_hours(ts) is False

    def test_17h59_is_business_hours(self):
        ts = datetime(2024, 3, 15, 17, 59, 59, tzinfo=UTC)
        assert is_off_hours(ts) is False

    def test_18h_is_off_hours(self):
        ts = datetime(2024, 3, 15, 18, 0, 0, tzinfo=UTC)
        assert is_off_hours(ts) is True

    def test_23h_is_off_hours(self):
        ts = datetime(2024, 3, 15, 23, 30, 0, tzinfo=UTC)
        assert is_off_hours(ts) is True

    def test_custom_window_narrow(self):
        """Custom 9–17 window."""
        ts_early = datetime(2024, 3, 15, 8, 30, 0, tzinfo=UTC)
        ts_within = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        ts_late = datetime(2024, 3, 15, 17, 30, 0, tzinfo=UTC)

        assert is_off_hours(ts_early, business_start=9, business_end=17) is True
        assert is_off_hours(ts_within, business_start=9, business_end=17) is False
        assert is_off_hours(ts_late, business_start=9, business_end=17) is True

    def test_custom_window_24h(self):
        """A 0–24 window means everything is business hours — nothing is off-hours."""
        for h in range(24):
            ts = datetime(2024, 3, 15, h, 0, 0, tzinfo=UTC)
            assert is_off_hours(ts, business_start=0, business_end=24) is False

    def test_custom_window_night_shift(self):
        """Night-shift window: 22:00–06:00 — note: wraparound not handled in Phase 2,
        but a user can set business_start=22, business_end=24 for partial coverage."""
        ts_in = datetime(2024, 3, 15, 23, 0, 0, tzinfo=UTC)
        ts_out = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        # 23h is within [22, 24) → NOT off-hours for a night-shift org
        assert is_off_hours(ts_in, business_start=22, business_end=24) is False
        # 10h is outside [22, 24) → off-hours for night-shift
        assert is_off_hours(ts_out, business_start=22, business_end=24) is True
