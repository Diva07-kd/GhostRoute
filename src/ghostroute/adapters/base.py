"""
GhostRoute — Abstract Base Adapter
====================================
All source-specific adapters must implement this interface.

Contract:
  - `parse()` is a generator — it yields CanonicalEvent objects one at a time.
    This means the pipeline can process arbitrarily large files without
    loading them entirely into memory.
  - Malformed records MUST be skipped (logged + counted), never crash the run.
  - Adapters track their own skip statistics via `_skip()`.

How to implement a new adapter
-------------------------------
1. Subclass `BaseAdapter`.
2. Override `parse(filepath) -> Iterator[CanonicalEvent]`.
3. In your parse loop, wrap each record in try/except and call `self._skip(reason)`.
4. Register the adapter in `pipeline/ingest.py`'s ADAPTER_REGISTRY.

See `lanl_adapter.py` as the canonical reference implementation.
"""

from __future__ import annotations

import abc
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path

from ghostroute.schema.canonical_event import CanonicalEvent


class BaseAdapter(abc.ABC):
    """
    Abstract base for all GhostRoute log adapters.

    Each subclass handles one log source format and maps it onto
    CanonicalEvent. The base class provides skip-tracking so the pipeline
    can surface per-adapter error statistics in IngestSummary.
    """

    def __init__(self) -> None:
        self._skip_count: int = 0
        self._skip_reasons: dict[str, int] = defaultdict(int)

    # ------------------------------------------------------------------
    # Required interface
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """
        Parse a log file and yield canonical events one at a time.

        Parameters
        ----------
        filepath:
            Absolute or relative path to the log file to parse.

        Yields
        ------
        CanonicalEvent
            One normalised event per source record. Invalid/malformed
            records must NOT be yielded — call `self._skip(reason)` instead.

        Implementation requirements
        ---------------------------
        - Must be a generator function (use `yield`, not `return [...]`).
        - Must never raise an exception for individual bad records —
          wrap each record in try/except.
        - May raise for file-not-found or unreadable file (the pipeline
          handles this at a higher level).
        """
        ...  # pragma: no cover

    # ------------------------------------------------------------------
    # Skip tracking (called by subclasses)
    # ------------------------------------------------------------------

    def _skip(self, reason: str) -> None:
        """
        Record one skipped/malformed record.

        Parameters
        ----------
        reason:
            Short human-readable description of why the record was skipped.
            Should be consistent across calls so reasons can be grouped and
            counted in the IngestSummary (e.g. "missing_timestamp",
            "validation_error", "unknown_event_id").
        """
        self._skip_count += 1
        self._skip_reasons[reason] += 1

    # ------------------------------------------------------------------
    # Read-only statistics (consumed by ingest.py)
    # ------------------------------------------------------------------

    @property
    def skip_count(self) -> int:
        """Total number of records skipped during the last `parse()` call."""
        return self._skip_count

    @property
    def skip_reasons(self) -> dict[str, int]:
        """Grouped skip reasons: {reason_string: count}."""
        return dict(self._skip_reasons)

    def reset_stats(self) -> None:
        """
        Reset skip counters.
        Call this before re-using an adapter instance for a second file.
        """
        self._skip_count = 0
        self._skip_reasons = defaultdict(int)

    # ------------------------------------------------------------------
    # Repr
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(skipped={self._skip_count})"
