# GhostRoute — Phase 1 Completion Reference

> **Status**: ✅ COMPLETE  
> **Date**: 2026-07-19  
> **Tests**: 108 passed / 0 failed / 0 warnings  
> **Runtime**: Python 3.14 (3.11+ compatible), uv + pyproject.toml

---

## What Was Built

Phase 1 implements the **Adapter Layer and Canonical Schema** — the foundation every downstream phase depends on. It produces validated, normalised JSONL files from four heterogeneous log source types.

### Files Created

```
ghostroute/
├── pyproject.toml                         ← uv/PEP 517, all deps, ruff/black/pytest config
├── README.md                              ← Architecture, schema docs, quick-start, extension guide
├── src/ghostroute/
│   ├── __init__.py
│   ├── schema/
│   │   ├── __init__.py
│   │   └── canonical_event.py             ← CanonicalEvent + EventType enum (THE contract)
│   ├── adapters/
│   │   ├── __init__.py
│   │   ├── base.py                        ← Abstract BaseAdapter + skip tracking
│   │   ├── lanl_adapter.py                ← redteam.txt / auth.txt / proc.txt
│   │   ├── evtx_adapter.py                ← .evtx binary + JSON/JSONL exports
│   │   ├── mordor_adapter.py              ← Mordor Winlogbeat JSONL
│   │   └── goad_adapter.py                ← GOAD Winlogbeat ECS JSON
│   ├── pipeline/
│   │   ├── __init__.py
│   │   └── ingest.py                      ← ingest_file() + IngestSummary + ADAPTER_REGISTRY
│   ├── cli.py                             ← typer CLI, rich table output
│   └── config.py                          ← GhostRouteConfig + structlog setup
├── tests/
│   ├── conftest.py                        ← Shared Path fixtures
│   ├── fixtures/
│   │   ├── sample_lanl_redteam.txt        ← 5 labeled attacker events
│   │   ├── sample_lanl_auth.txt           ← 20 auth events (3 failures)
│   │   ├── sample_lanl_proc.txt           ← 10 proc events (6 starts)
│   │   ├── sample.evtx.json               ← 8 events (7 supported + 1 unsupported)
│   │   ├── sample_mordor.json             ← 5 Winlogbeat events with ATT&CK labels
│   │   └── sample_goad.json               ← 5 GOAD lab events (sevenkingdoms domain)
│   ├── test_canonical_event.py            ← 27 schema unit tests
│   ├── test_lanl_adapter.py               ← 26 LANL adapter tests
│   ├── test_evtx_adapter.py               ← 15 EVTX adapter tests
│   ├── test_mordor_adapter.py             ← 13 Mordor adapter tests
│   ├── test_goad_adapter.py               ← 14 GOAD adapter tests
│   └── test_pipeline_ingest.py            ← 13 integration tests
└── scripts/
    └── fetch_sample_data.py               ← Generates 50–200 row fixtures locally
```

---

## Acceptance Criteria — All Met

| Criterion | Status |
|---|---|
| All 4 adapters parse fixtures without crashing | ✅ |
| `pytest` passes with 108 tests across schema + adapters + pipeline | ✅ |
| `ghostroute ingest` produces valid JSONL + accurate summary | ✅ |
| New adapter needs only `base.py` + one existing adapter to implement | ✅ |

---

## Key Design Decisions (for Phase 2+ reference)

### Canonical Schema
- `CanonicalEvent` uses `model_config = ConfigDict(extra="forbid")` — unmapped fields must go into `extra`, never silently attach to the model. This prevents schema drift.
- `timestamp` validator rejects naive datetimes. All timestamps are UTC-aware. This is the primary correctness invariant for Phase 4 timeline reconstruction.
- `EventType` is a `str` enum, not a free string. Detection rules in Phase 3 match on `event_type` values — typos are hard errors at ingest, not silent misses.
- `technique_label` is `None` for all sources except LANL redteam and Mordor, which provide ground truth. Phase 3 ML training must only use records where this is non-null.

### Adapter Interface
- All adapters are generators (`yield`, not `return [...]`). This enables O(1) memory processing of files larger than RAM.
- Skip counting uses `self._skip(reason)` — reasons are aggregated into `IngestSummary.skip_reasons`. This lets analysts see what's noisy in their data.
- `ADAPTER_REGISTRY` in `pipeline/ingest.py` is the single registration point. Adding a new adapter = one dict entry, no other code changes.

### GOAD Adapter
- Implemented against standard Winlogbeat ECS JSON (Winlogbeat → Logstash/Elasticsearch path).
- GOAD has no ground-truth technique labels — `technique_label` is always `None`. Labels must come from analyst annotation or correlation in later phases.
- src_entity ≠ dst_entity guard prevents logon events where subject = target from collapsing graph nodes.

### Output Format
- JSONL (newline-delimited JSON) — one `CanonicalEvent` per line.
- Every line is independently parseable: `CanonicalEvent.from_jsonl_line(line)`.
- Phase 2+ reads these files with a simple `for line in open(path)` loop.

---

## How to Run

```bash
# Install (once)
pip install uv
uv sync --dev
uv pip install pytest pytest-cov ruff black   # if dev extras not installed

# Run tests
uv run pytest tests/ -v

# Run ingestion on LANL redteam sample
uv run ghostroute ingest \
  --source tests/fixtures/sample_lanl_redteam.txt \
  --type lanl \
  --output output/lanl_canonical.jsonl

# Generate larger fixture files
uv run python scripts/fetch_sample_data.py
```

---

## Known Limitations / Phase 2 Considerations

1. **EVTX raw binary mode** — `python-evtx` is installed but only the JSON export mode was covered by tests (no `.evtx` binary fixtures committed). Raw binary mode is implemented and callable but untested with real `.evtx` files.
2. **GOAD field mapping** — assumed standard Winlogbeat ECS format. If your lab uses a custom Logstash pipeline with renamed fields, update the field paths in `goad_adapter.py::_map_record()` and the comment block at the top.
3. **No deduplication** — Phase 1 does not deduplicate events by `event_id`. Phase 4 (graph engine) will need to handle this.
4. **No enrichment** — `extra` fields are preserved but not validated. Phase 2 may want to extract common `extra` sub-fields into typed schema extensions.
5. **Structlog version** — `structlog >= 24.0` was specified but `26.1.0` was installed (latest). API is compatible, no issues observed.

---

## Phase 2 Entry Point

Phase 2 (Feature Engineering) should:
1. Read JSONL output from `ingest_file()` using `CanonicalEvent.from_jsonl_line()`.
2. Operate exclusively on `CanonicalEvent` fields — never inspect `source_type` for conditional logic.
3. Add computed features to `extra` (or extend the schema with a `features: dict[str, float]` field if typed features are needed).
4. Use `technique_label` (non-null records) as the ML training signal.
