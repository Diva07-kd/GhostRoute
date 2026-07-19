"""
GhostRoute — Featurize Pipeline Orchestration (Phase 2)
=========================================================
`featurize_file` is the main entry point for Phase 2.

Algorithm (ordered — do not reorder steps)
-------------------------------------------
  1. Read all CanonicalEvent records from input JSONL
  2. Sort by timestamp ASCENDING (causal ordering guarantee)
  3. Initialise a fresh EntityProfileStore (scoped to this file only)
  4. For each event in sorted order:
     a. Build temporal features (pure functions)
     b. Build frequency features by READING from store
     c. Construct FeatureVector
     d. Write FeatureVector JSONL line to output
     e. Call store.record_event(event) — WRITE always last
  5. Return FeaturizeSummary

WHY sort first?
  The EntityProfileStore assumes ascending timestamp order from its caller.
  Feeding it unsorted events will silently produce wrong counts.
  Input JSONL files produced by Phase 1's ingest_file() are NOT guaranteed
  to be timestamp-ordered (adapter parsing order may not match event time),
  so we must sort explicitly.

WHY in-memory sort?
  Phase 2 operates on canonical JSONL, not raw multi-GB log files.
  The canonical JSONL from Phase 1 fixtures is a few thousand rows.
  External-merge sort would be a significant complexity increase for zero
  benefit at this scale. If files ever exceed available RAM, revisit.

WHY one store per file?
  Features are per-source-dataset baselines. LANL entity names and GOAD
  entity names may collide textually but represent different environments.
  Sharing a store would produce meaningless mixed baselines.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import structlog

from ghostroute.features.entity_profile import EntityProfileStore
from ghostroute.features.feature_schema import FeatureVector, FeaturizeSummary
from ghostroute.features.frequency_features import build_frequency_features
from ghostroute.features.temporal_features import (
    day_of_week,
    hour_of_day,
    is_off_hours,
)
from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)


def _read_canonical_events(input_path: Path) -> list[CanonicalEvent]:
    """
    Read all CanonicalEvent records from a JSONL file.

    Skips blank lines silently.
    Raises ValueError with line number on malformed JSON.
    """
    events: list[CanonicalEvent] = []
    with open(input_path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(CanonicalEvent.from_jsonl_line(line))
            except Exception as exc:
                log.warning(
                    "featurize_skip_malformed_line",
                    lineno=lineno,
                    reason=str(exc),
                )
    return events


def _featurize_stream(
    events: list[CanonicalEvent],
    business_start: int,
    business_end: int,
) -> Iterator[FeatureVector]:
    """
    Core featurization loop — yields one FeatureVector per event.

    Events must already be sorted by timestamp ascending (the caller sorts).
    """
    store = EntityProfileStore()

    for event in events:
        ts = event.timestamp

        # ----------------------------------------------------------------
        # Step 1: BUILD TEMPORAL FEATURES (pure — no store read)
        # ----------------------------------------------------------------
        temporal = {
            "hour_of_day": hour_of_day(ts),
            "day_of_week": day_of_week(ts),
            "is_off_hours": is_off_hours(ts, business_start, business_end),
            "seconds_since_last_event_for_src_entity": store.get_seconds_since_last(
                event.src_entity, ts
            ),
        }

        # ----------------------------------------------------------------
        # Step 2: READ FREQUENCY FEATURES from store (before recording)
        # ----------------------------------------------------------------
        frequency = build_frequency_features(event, store)

        # ----------------------------------------------------------------
        # Step 3: CONSTRUCT FeatureVector
        # ----------------------------------------------------------------
        fv = FeatureVector(
            event_id=event.event_id,
            timestamp=ts,
            src_entity=event.src_entity,
            dst_entity=event.dst_entity,
            event_type=event.event_type.value,
            technique_label=event.technique_label,
            **temporal,
            **frequency,
        )

        yield fv

        # ----------------------------------------------------------------
        # Step 4: UPDATE STORE (always last — read-before-write contract)
        # ----------------------------------------------------------------
        store.record_event(event)


def featurize_file(
    input_path: Path,
    output_path: Path,
    business_start: int = 8,
    business_end: int = 18,
) -> FeaturizeSummary:
    """
    Read canonical JSONL, compute causal features, write feature JSONL.

    Parameters
    ----------
    input_path:
        Path to canonical JSONL produced by Phase 1's ingest_file().
    output_path:
        Path to write the FeatureVector JSONL output.
        Parent directories are created if needed.
    business_start:
        First business hour (inclusive, UTC). Default 8.
    business_end:
        First off-hour after business (exclusive, UTC). Default 18.

    Returns
    -------
    FeaturizeSummary with counts and timing.

    Raises
    ------
    FileNotFoundError: if input_path does not exist.
    """
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    log.info(
        "featurize_start",
        input=str(input_path),
        output=str(output_path),
        business_hours=f"{business_start:02d}:00–{business_end:02d}:00 UTC",
    )

    start_time = time.perf_counter()

    # ----------------------------------------------------------------
    # Step 1: Read
    # ----------------------------------------------------------------
    events = _read_canonical_events(input_path)
    log.info("featurize_loaded", count=len(events))

    # ----------------------------------------------------------------
    # Step 2: Sort by timestamp (causal ordering guarantee)
    # ----------------------------------------------------------------
    events.sort(key=lambda e: e.timestamp)
    log.info("featurize_sorted")

    # ----------------------------------------------------------------
    # Step 3: Featurize and write
    # ----------------------------------------------------------------
    total = 0
    labeled = 0
    with_process = 0

    with open(output_path, "w", encoding="utf-8") as out_fh:
        for fv in _featurize_stream(events, business_start, business_end):
            out_fh.write(fv.to_jsonl_line() + "\n")
            total += 1
            if fv.technique_label is not None:
                labeled += 1
            if fv.process_prior_count_for_src_entity is not None:
                with_process += 1

    elapsed = time.perf_counter() - start_time

    summary = FeaturizeSummary(
        input_path=str(input_path.resolve()),
        output_path=str(output_path.resolve()),
        total_events=total,
        labeled_events=labeled,
        events_with_process=with_process,
        processing_time_seconds=round(elapsed, 4),
    )

    log.info(
        "featurize_done",
        total=total,
        labeled=labeled,
        elapsed_s=summary.processing_time_seconds,
    )

    return summary
