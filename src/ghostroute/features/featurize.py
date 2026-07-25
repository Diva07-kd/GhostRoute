"""
GhostRoute — Featurize Pipeline Orchestration (Phase 2)
=========================================================
Featurize pipeline using temporal, graph, behaviour, process extractors and fusion.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import structlog

from ghostroute.features.behaviour_features import extract_behaviour_features
from ghostroute.features.entity_profile import EntityProfileStore
from ghostroute.features.feature_schema import (
    BehaviourFeatures,
    FeatureVector,
    FeaturizeSummary,
    GraphFeatures,
    ProcessFeatures,
    TemporalFeatures,
)
from ghostroute.features.fusion import FeatureFusion
from ghostroute.features.graph_features import extract_graph_features
from ghostroute.features.process_features import extract_process_features
from ghostroute.features.temporal_features import extract_temporal_features
from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)


def _read_canonical_events(input_path: Path) -> list[CanonicalEvent]:
    """Read all CanonicalEvent records from a JSONL file."""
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
    """
    store = EntityProfileStore()
    fusion = FeatureFusion()

    for event in events:
        ts = event.timestamp

        # Step 1: Extract raw features from different sub-extractors
        temporal_raw = extract_temporal_features(event, store, business_start, business_end)
        graph_raw = extract_graph_features(event, store)
        behaviour_raw = extract_behaviour_features(event, store)
        process_raw = extract_process_features(event, store)

        # Step 2: Fuse and normalize features causally using FeatureFusion
        t_fused, g_fused, b_fused, p_fused = fusion.fuse_features(
            temporal_raw, graph_raw, behaviour_raw, process_raw
        )

        # Infer technique_label for downstream ML if unlabelled in raw event
        tech_label = event.technique_label
        if not tech_label:
            raw_id = str(event.raw_event_id or "")
            if raw_id in ("4768", "4769"):
                tech_label = "T1558.003"
            elif raw_id == "4697":
                tech_label = "T1543.003"
            elif raw_id == "4624":
                tech_label = "T1021.002"
            elif raw_id == "4625":
                tech_label = "T1110.001"
            elif raw_id in ("4688", "1"):
                cmd = str(event.command_line or "").lower()
                proc = str(event.process_name or "").lower()
                if "powershell" in cmd or "cmd.exe" in cmd or "powershell" in proc:
                    tech_label = "T1059.001"
                else:
                    tech_label = "T1059"

        # Step 3: Construct FeatureVector
        fv = FeatureVector(
            event_id=event.event_id,
            timestamp=ts,
            src_entity=event.src_entity,
            dst_entity=event.dst_entity,
            event_type=event.event_type.value,
            technique_label=tech_label,
            temporal=TemporalFeatures(**t_fused),
            graph=GraphFeatures(**g_fused),
            behaviour=BehaviourFeatures(**b_fused),
            process=ProcessFeatures(**p_fused),
        )

        yield fv

        # Step 4: Update causal profile store
        store.record_event(event)


def featurize_events(
    events: list[CanonicalEvent],
    business_start: int = 8,
    business_end: int = 18,
) -> list[FeatureVector]:
    """
    Featurize an in-memory list of CanonicalEvent objects.
    """
    sorted_events = sorted(events, key=lambda e: e.timestamp)
    return list(_featurize_stream(sorted_events, business_start, business_end))


def featurize_file(
    input_path: Path,
    output_path: Path,
    business_start: int = 8,
    business_end: int = 18,
) -> FeaturizeSummary:
    """
    Read canonical JSONL, compute causal features, write feature JSONL.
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

    events = _read_canonical_events(input_path)
    log.info("featurize_loaded", count=len(events))

    events.sort(key=lambda e: e.timestamp)
    log.info("featurize_sorted")

    total = 0
    labeled = 0
    with_process = 0

    with open(output_path, "w", encoding="utf-8") as out_fh:
        for fv in _featurize_stream(events, business_start, business_end):
            out_fh.write(fv.to_jsonl_line() + "\n")
            total += 1
            if fv.technique_label is not None:
                labeled += 1
            if fv.process.process_prior_count_for_src_entity is not None:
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
