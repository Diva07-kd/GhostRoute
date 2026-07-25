# GhostRoute

> **Lateral-movement detection and reconstruction for SOC analysts.**

GhostRoute ingests heterogeneous security event logs, normalises them into a single canonical schema, and (in later phases) runs detection, graph reconstruction, and evidence packaging. This repository contains **Phase 1**: the Adapter Layer and Canonical Schema.

---

## Architecture Overview

```
Raw Logs (EVTX / LANL / Mordor / GOAD)
         │
         ▼
  ┌─────────────┐
  │ Adapter Layer│  ← you are here (Phase 1)
  └──────┬──────┘
         │ CanonicalEvent (JSONL)
         ▼
  ┌─────────────────┐
  │ Feature Engineer │  (Phase 2)
  └──────┬──────────┘
         │
         ▼
  ┌──────────────────────────────┐
  │ Detection Engine             │  (Phase 3)
  │ Sigma rules + Isolation Forest│
  │ + LightGBM                   │
  └──────┬───────────────────────┘
         │
         ▼
  ┌──────────────┐   ┌────────────────────┐
  │ Graph Engine  │ → │ Reconstruction Eng │  (Phase 4)
  └──────────────┘   └────────────────────┘
         │
         ▼
  ┌────────────────────┐
  │ Evidence Layer     │  (Phase 5)
  │ Dashboard / API    │
  └────────────────────┘
```

---

## The Canonical Schema

The `CanonicalEvent` (defined in `src/ghostroute/schema/canonical_event.py`) is the **single contract** between the Adapter Layer and every downstream stage. It is the *only* layer that knows where data came from — everything after it operates purely on `CanonicalEvent` objects.

**Why this matters:**
- Detection rules don't need to know whether a logon came from EVTX event 4624 or a LANL `auth.txt` row.
- The graph engine doesn't need to know field names differ between Sysmon and Mordor.
- When you add a new log source in the future, you only write one new adapter — zero changes to detection, graph, or reconstruction code.

**Core fields:**

| Field | Type | Purpose |
|---|---|---|
| `event_id` | `str` | Stable unique ID for deduplication in graph/evidence layers |
| `timestamp` | `datetime (UTC)` | Timeline reconstruction — must be timezone-aware |
| `source_type` | `Literal[...]` | Provenance tracking — which adapter produced this event |
| `event_type` | `EventType` enum | Normalised category used by detection rules |
| `src_entity` | `str` | Graph node: source host/account |
| `dst_entity` | `str?` | Graph node: destination host/account |
| `technique_label` | `str?` | Ground-truth MITRE label (LANL/Mordor only) — used for ML training |
| `extra` | `dict` | Preserved source-specific fields — not relied upon downstream |

---

## Quick Start

### Prerequisites

- Python 3.11+
- [`uv`](https://docs.astral.sh/uv/) — `pip install uv` or `curl -Lsf https://astral.sh/uv/install.sh | sh`

### Installation

```bash
# Clone the repository
git clone <repo-url>
cd ghostroute

# Install with uv (creates .venv automatically)
uv sync --dev

# Activate the virtual environment
source .venv/bin/activate        # Linux/macOS
.venv\Scripts\activate           # Windows
```

### Run Ingestion

```bash
# Ingest a LANL redteam file
ghostroute ingest \
  --source tests/fixtures/sample_lanl_redteam.txt \
  --type lanl \
  --output output/lanl_canonical.jsonl

# Ingest a Windows EVTX JSON export
ghostroute ingest \
  --source tests/fixtures/sample.evtx.json \
  --type evtx \
  --output output/evtx_canonical.jsonl
```

The command prints an `IngestSummary` table at the end of each run:

```
┌─────────────────────┬────────┐
│ Metric              │  Count │
├─────────────────────┼────────┤
│ Total records read  │   5000 │
│ Successfully parsed │   4987 │
│ Skipped / malformed │     13 │
│ Processing time (s) │   0.42 │
└─────────────────────┴────────┘
```

### Run Tests

```bash
pytest                     # run all tests
pytest -v --cov=ghostroute  # with coverage
```

All tests use local fixture files — **no network access required**.

---

## Adding a New Adapter

To add support for a fifth (or sixth…) log source:

1. **Create `src/ghostroute/adapters/your_source_adapter.py`**

```python
from pathlib import Path
from typing import Iterator
from ghostroute.adapters.base import BaseAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
import structlog

log = structlog.get_logger()

# Field mapping:
# your_source.field_a  → CanonicalEvent.src_entity
# your_source.field_b  → CanonicalEvent.dst_entity
# ...

class YourSourceAdapter(BaseAdapter):
    """Adapter for YourSource log format."""

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        with open(filepath) as f:
            for line in f:
                try:
                    raw = parse_your_format(line)
                    yield CanonicalEvent(
                        timestamp=raw["time"],
                        source_type="your_source",   # add to Literal in canonical_event.py
                        src_entity=raw["field_a"],
                        event_type=EventType.logon,
                        extra={},
                    )
                except Exception as exc:
                    self._skip(str(exc))
                    log.warning("skipped_record", reason=str(exc))
```

2. **Register it in `src/ghostroute/pipeline/ingest.py`** — add one line to `ADAPTER_REGISTRY`.

3. **Add `"your_source"` to the `source_type` `Literal` in `canonical_event.py`**.

4. **Add a fixture file** to `tests/fixtures/` and a test module `tests/test_yoursource_adapter.py`.

That's it — detection rules, graph engine, and reconstruction code require zero changes.

---

## Project Structure

```
ghostroute/
├── pyproject.toml              # uv / PEP 517 build config
├── README.md
├── src/
│   └── ghostroute/
│       ├── schema/
│       │   └── canonical_event.py   # THE contract between all phases
│       ├── adapters/
│       │   ├── base.py              # Abstract interface all adapters implement
│       │   ├── evtx_adapter.py
│       │   ├── lanl_adapter.py
│       │   ├── mordor_adapter.py
│       │   └── goad_adapter.py
│       ├── pipeline/
│       │   └── ingest.py            # Orchestration + IngestSummary
│       ├── cli.py                   # typer CLI
│       └── config.py
├── tests/
│   ├── fixtures/                    # Sample data for each source type
│   └── test_*.py
└── scripts/
    └── fetch_sample_data.py         # Generates fixture files locally
```

---

## Scientific Realignment: ML-Assisted Reconstruction

GhostRoute operates on a hybrid architecture. It is scientifically realigned as follows:
- **Graph Traversal & Path Reconstruction**: Entirely deterministic. Traversal is performed using depth-first search (DFS) over time-respecting security session sequences.
- **Machine Learning Role**: Machine Learning (such as the Campaign Continuity Model and Isolation Forest models) **assists** reconstruction by predicting transition likelihoods between sessions, flagging anomalies, and providing probabilistic weights to calibrate overall route confidence. Machine learning does *not* independently reconstruct or hallucinate paths.

---

## License

MIT — see `LICENSE` for details.
