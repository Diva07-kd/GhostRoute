"""
GhostRoute — Pipeline Orchestration
======================================
`ingest_file` is the main entry point for Phase 1.

Flow
----
  filepath + source_type
       │
       ▼
  Adapter (selected from ADAPTER_REGISTRY)
       │  yields CanonicalEvent (or skips malformed records)
       ▼
  Pydantic validation (already guaranteed by CanonicalEvent constructor)
       │
       ▼
  JSONL output file (one CanonicalEvent per line)
       │
       ▼
  IngestSummary (returned to caller / CLI)

The pipeline never crashes on bad records — all errors are captured in
IngestSummary.skip_reasons so the analyst can see what was noisy.
"""

from __future__ import annotations

import time
from pathlib import Path

import structlog
from pydantic import BaseModel

from ghostroute.adapters.base import BaseAdapter
from ghostroute.adapters.cef_adapter import CefAdapter
from ghostroute.adapters.evtx_adapter import EvtxAdapter
from ghostroute.adapters.goad_adapter import GoadAdapter
from ghostroute.adapters.lanl_adapter import LanlAdapter
from ghostroute.adapters.mordor_adapter import MordorAdapter
from ghostroute.adapters.syslog_adapter import SyslogAdapter
from ghostroute.adapters.universal_adapter import UniversalAdapter
from ghostroute.adapters.windows_telemetry_adapter import WindowsTelemetryAdapter
from ghostroute.adapters.linux_telemetry_adapter import LinuxTelemetryAdapter
from ghostroute.adapters.network_telemetry_adapter import NetworkTelemetryAdapter
from ghostroute.adapters.cloud_telemetry_adapter import CloudTelemetryAdapter
from ghostroute.adapters.container_telemetry_adapter import ContainerTelemetryAdapter
from ghostroute.adapters.dataset_adapter import DatasetAdapter

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Adapter registry — add new adapters here, nowhere else
# ---------------------------------------------------------------------------
ADAPTER_REGISTRY: dict[str, type[BaseAdapter]] = {
    "evtx": EvtxAdapter,
    "lanl": LanlAdapter,
    "mordor": MordorAdapter,
    "goad": GoadAdapter,
    "syslog": SyslogAdapter,
    "cef": CefAdapter,
    "universal": UniversalAdapter,
    
    # New Telemetry Expansion
    "windows": WindowsTelemetryAdapter,
    "linux": LinuxTelemetryAdapter,
    "network": NetworkTelemetryAdapter,
    "cloud": CloudTelemetryAdapter,
    "container": ContainerTelemetryAdapter,
    "dataset": DatasetAdapter,
}



class IngestSummary(BaseModel):
    """
    Summary of a single ingest_file() run.

    Returned to the CLI for display and to integration tests for assertions.
    All counts are non-negative integers.
    """

    source_type: str
    """Which adapter was used."""

    input_path: str
    """Absolute path to the source file."""

    output_path: str
    """Absolute path to the output JSONL file."""

    total_records: int = 0
    """Total records encountered (parsed + skipped)."""

    records_converted: int = 0
    """Records successfully written to JSONL output."""

    records_skipped: int = 0
    """Records that could not be parsed or validated."""

    skip_reasons: dict[str, int] = {}
    """Grouped skip reasons: {reason_string: count}."""

    processing_time_seconds: float = 0.0
    """Wall-clock time from start to finish of ingest_file()."""

    @property
    def success_rate(self) -> float:
        """Fraction of records successfully converted (0.0–1.0)."""
        if self.total_records == 0:
            return 0.0
        return self.records_converted / self.total_records


def ingest_file(
    filepath: Path,
    source_type: str,
    output_path: Path,
) -> IngestSummary:
    """
    Ingest a single log file and write canonical events to JSONL.

    Parameters
    ----------
    filepath:
        Path to the raw log file to ingest.
    source_type:
        One of: "evtx", "lanl", "mordor", "goad".
        Must match a key in ADAPTER_REGISTRY.
    output_path:
        Path to write the output JSONL file.
        Parent directories will be created if they do not exist.

    Returns
    -------
    IngestSummary
        Counts and timing for this run.

    Raises
    ------
    ValueError
        If source_type is not registered in ADAPTER_REGISTRY.
    FileNotFoundError
        If filepath does not exist.
    """
    if source_type not in ADAPTER_REGISTRY:
        raise ValueError(
            f"Unknown source_type {source_type!r}. " f"Available: {sorted(ADAPTER_REGISTRY.keys())}"
        )

    if not filepath.exists():
        raise FileNotFoundError(f"Input file not found: {filepath}")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    adapter_cls = ADAPTER_REGISTRY[source_type]
    adapter = adapter_cls()

    summary = IngestSummary(
        source_type=source_type,
        input_path=str(filepath.resolve()),
        output_path=str(output_path.resolve()),
    )

    log.info(
        "ingest_start",
        source_type=source_type,
        input=str(filepath),
        output=str(output_path),
    )

    start_time = time.perf_counter()
    records_written = 0

    try:
        with open(output_path, "w", encoding="utf-8") as out_fh:
            for event in adapter.parse(filepath):
                # event is already a validated CanonicalEvent (Pydantic guarantees this)
                out_fh.write(event.to_jsonl_line() + "\n")
                records_written += 1

    except Exception as exc:
        # File-level errors (not record-level) — re-raise after logging
        log.error("ingest_file_error", exc=str(exc), exc_info=True)
        raise

    elapsed = time.perf_counter() - start_time

    # Merge adapter skip counts into summary
    total = records_written + adapter.skip_count
    summary = IngestSummary(
        source_type=source_type,
        input_path=str(filepath.resolve()),
        output_path=str(output_path.resolve()),
        total_records=total,
        records_converted=records_written,
        records_skipped=adapter.skip_count,
        skip_reasons=adapter.skip_reasons,
        processing_time_seconds=round(elapsed, 4),
    )

    log.info(
        "ingest_done",
        total=summary.total_records,
        converted=summary.records_converted,
        skipped=summary.records_skipped,
        elapsed_s=summary.processing_time_seconds,
    )

    return summary
