# GhostRoute — Phase 2 Completion Reference

> **Status**: ✅ COMPLETE  
> **Date**: 2026-07-19  
> **Tests**: 233 passed / 0 failed / 0 warnings / 1 skipped  
> **Runtime**: Python 3.11+, uv + pyproject.toml

---

## Phase 2 Goals & Accomplishments

Phase 2 implements the **Feature Engineering Layer**. It consumes validated `CanonicalEvent` JSONL streams (Phase 1 output) and outputs a sequence of `FeatureVector` JSONL records. Each event is enriched with temporal features, per-entity historical frequency counts, novelty flags, process rarity context, and destination entity fan-out metrics.

### Key Technical Achievement: Causal Invariance (No Lookahead Leakage)
A strict, mathematically clean constraint has been enforced across the entire layer: **zero lookahead leakage**.
- **The Core Invariant**: Features for an event at timestamp $T$ are computed using *only* the state accumulated from events occurring strictly *before* $T$ (i.e. in the historical interval $[0, T)$).
- **The Contract**: Expose a read-before-write design via `EntityProfileStore` where state read calls (`get_*`) for an event are processed first, and the event itself is recorded (`record_event`) only *after* its features are completely derived.
- **The Validation**: Implemented an explicit regression test `tests/test_no_lookahead_leakage.py` that fails loudly if future data is ever permitted to corrupt earlier feature states.

---

## Files Added or Modified in Phase 2

```
src/ghostroute/
├── features/
│   ├── __init__.py            ← Package entry point exposing FeatureVector & EntityProfileStore
│   ├── feature_schema.py      ← FeatureVector Pydantic v2 model & FeaturizeSummary
│   ├── entity_profile.py      ← EntityProfileStore (in-memory causal tracking)
│   ├── temporal_features.py   ← Hour of day, day of week, and UTC-based business off-hours
│   ├── frequency_features.py  ← Causal feature extractors (prior counts, novelty, fan-out)
│   └── featurize.py           ← Orchestrates event sorting and causal streaming
└── cli.py                     ← Added `featurize` subcommand, formatted summary table output

tests/
├── test_feature_schema.py     ← Validates boundary conditions and JSONL round-trips
├── test_entity_profile.py     ← Tests in-memory counter states, timing, and empty/unseen defaults
├── test_temporal_features.py  ← Verifies UTC business off-hours and weekday/hour mapping
├── test_frequency_features.py ← Validates causal profile query states
├── test_featurize_pipeline.py ← End-to-end integration tests over all adapter fixtures
└── test_no_lookahead_leakage.py ← Explicit lookahead leakage verification
```

---

## Feature Vector Schema Details

The `FeatureVector` model implements strict validation using `ConfigDict(extra="forbid")` and consists of the following attributes:

| Field Group | Attribute Name | Type | Description |
|---|---|---|---|
| **Identity & Joining** | `event_id` | `str` | Join key back to the raw `CanonicalEvent`. |
| | `timestamp` | `datetime (UTC)` | Passthrough timezone-aware datetime. |
| | `src_entity` | `str` | Passthrough actor entity. |
| | `dst_entity` | `str?` | Passthrough target entity (optional). |
| | `event_type` | `str` | Passthrough category string. |
| **Label** | `technique_label` | `str?` | **Passthrough only**. Ground-truth label. Sealed from feature computations. |
| **Temporal Features** | `hour_of_day` | `int (0-23)` | UTC hour component. |
| | `day_of_week` | `int (0-6)` | ISO weekday index (0=Monday, 6=Sunday). |
| | `is_off_hours` | `bool` | `True` if time is outside configured business hours (default: [08:00, 18:00) UTC). |
| | `seconds_since_last_event_for_src_entity` | `float?` | Seconds elapsed since entity's previous event (`None` if first-ever). |
| **Frequency Features** | `src_dst_pair_prior_count` | `int` | Count of times this exact (src, dst) pair was seen prior to this event. |
| | `src_dst_pair_is_novel` | `bool` | `True` if `src_dst_pair_prior_count == 0`. |
| | `process_prior_count_for_src_entity` | `int?` | Prior process count run by this entity (`None` if event lacks process name). |
| | `dst_entity_fanout_for_src_entity` | `int` | Count of *distinct* destination entities touched by the actor prior to this event. |
| | `event_type_prior_count_for_src_entity` | `int` | Count of times the entity triggered this event type prior to this event. |

---

## CLI Command Reference

The `ghostroute` CLI now supports the `featurize` subcommand. Adding this second subcommand automatically restores Typer's multi-subcommand routing:
- `ghostroute ingest` (ingests raw logs to canonical events)
- `ghostroute featurize` (computes features from canonical events)

### Example Usage:
```bash
# Phase 1: Ingestion
uv run ghostroute ingest \
  --source tests/fixtures/sample_lanl_redteam.txt \
  --type lanl \
  --output output/lanl_canonical.jsonl

# Phase 2: Feature Engineering
uv run ghostroute featurize \
  --input output/lanl_canonical.jsonl \
  --output output/lanl_features.jsonl
```

### Output Summary Format:
```
GhostRoute — featurizing lanl_canonical.jsonl ...

                           GhostRoute Featurize Summary                           
+-------------------------------------------------------------------------------+
| Metric                         |                                        Value |
|--------------------------------+----------------------------------------------|
| Input file                     | .../output/lanl_canonical.jsonl              |
| Output file                    | .../output/lanl_features.jsonl               |
|                                |                                              |
| Total events featurized        |                                            5 |
| Events with technique label    |                                    5 (100.0%) |
| Events with process context    |                                      0 (0.0%) |
| Processing time (s)            |                                       0.0019 |
+-------------------------------------------------------------------------------+

[OK] Output written to output\lanl_features.jsonl (5 feature vectors)
```

---

## Future Entry Point: Phase 3 (Detection Engine)

Downstream ML models and rules will read the `FeatureVector` JSONL.
1. **Deduplication / Splitting**: Do not split datasets randomly across rows. To evaluate causal models correctly, use **temporal train/test splits** (e.g. train on the first 80% of events, test on the remaining 20%).
2. **Imputation**: Maintain `None` as distinct sentinels. For models that do not natively handle missing values, impute `seconds_since_last_event_for_src_entity` to a large default value (representing an infinite historical gap) and `process_prior_count` to `-1` or a dedicated category, rather than fabricating `0.0`.
3. **Cross-Source Evaluation**: Train models separately on each source baseline to preserve environment-specific semantics.
