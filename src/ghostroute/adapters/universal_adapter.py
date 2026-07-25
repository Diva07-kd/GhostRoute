"""
GhostRoute — Universal Log Adapter
====================================
Auto-detects the log format of any file and delegates to the right adapter.

Detection priority:
  1. File extension (.evtx → EvtxAdapter)
  2. First-bytes magic ("<?xml" → EvtxAdapter XML export)
  3. Content sniffing (CEF:0, JSON/JSONL, CSV, syslog, plain regex)

The UniversalAdapter is the entry point for any unknown file. You can also
call `detect_adapter()` standalone to get the adapter class without parsing.

Usage:
    adapter = UniversalAdapter()
    events = list(adapter.parse(Path("unknown_log.log")))
"""

from __future__ import annotations

import csv
import re
from collections.abc import Iterator
from pathlib import Path

import structlog

from ghostroute.adapters.base import BaseAdapter
from ghostroute.adapters.cef_adapter import CefAdapter
from ghostroute.adapters.deep_parser import DeepUniversalAdapter
from ghostroute.adapters.evtx_adapter import EvtxAdapter
from ghostroute.adapters.goad_adapter import GoadAdapter
from ghostroute.adapters.lanl_adapter import LanlAdapter
from ghostroute.adapters.mordor_adapter import MordorAdapter
from ghostroute.adapters.syslog_adapter import SyslogAdapter
from ghostroute.adapters.windows_telemetry_adapter import WindowsTelemetryAdapter
from ghostroute.adapters.linux_telemetry_adapter import LinuxTelemetryAdapter
from ghostroute.adapters.network_telemetry_adapter import NetworkTelemetryAdapter
from ghostroute.adapters.cloud_telemetry_adapter import CloudTelemetryAdapter
from ghostroute.adapters.container_telemetry_adapter import ContainerTelemetryAdapter
from ghostroute.adapters.dataset_adapter import DatasetAdapter
from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Supported source_type → adapter class mapping
# ---------------------------------------------------------------------------
ADAPTER_REGISTRY: dict[str, type[BaseAdapter]] = {
    "evtx": EvtxAdapter,
    "goad": GoadAdapter,
    "lanl": LanlAdapter,
    "mordor": MordorAdapter,
    "syslog": SyslogAdapter,
    "cef": CefAdapter,
    "universal": DeepUniversalAdapter,
    
    # New Telemetry Expansion
    "windows": WindowsTelemetryAdapter,
    "linux": LinuxTelemetryAdapter,
    "network": NetworkTelemetryAdapter,
    "cloud": CloudTelemetryAdapter,
    "container": ContainerTelemetryAdapter,
    "dataset": DatasetAdapter,
}

# Source types where we try both (JSON ambiguity)
_JSON_CANDIDATES = ["goad", "mordor"]

# Syslog hostname/process pattern
_SYSLOG_3164_RE = re.compile(
    r"^(?:<\d+>)?[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+",
)
_SYSLOG_5424_RE = re.compile(r"^<\d+>\d+\s+\S+T\S+\s+\S+\s+\S+\s+")


def _read_head(filepath: Path, n_bytes: int = 4096) -> str:
    """Read the first n bytes of a file as text (UTF-8, ignore errors)."""
    try:
        with open(filepath, "rb") as fh:
            raw = fh.read(n_bytes)
        # Detect if this is a binary EVTX file
        if raw[:8] == b"ElfFile\x00":
            return "__EVTX_BINARY__"
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _sniff_json_source(head: str) -> str | None:
    """
    Determine whether JSON/JSONL is GOAD, Mordor, CloudTrail, K8s, Zeek, Suricata, Docker, or OSQuery.
    """
    # CloudTrail
    if '"eventSource"' in head or '"userIdentity"' in head or '"Records"' in head:
        return "cloud"
    # Kubernetes Audit
    if '"stageTimestamp"' in head or '"requestURI"' in head or '"objectRef"' in head:
        return "container"
    # Zeek
    if '"id.orig_h"' in head or '"id.resp_h"' in head or '"uid"' in head:
        return "network"
    # Suricata
    if '"event_type"' in head or '"flow_id"' in head:
        return "network"
    # OSQuery
    if '"hostIdentifier"' in head or '"calendarTime"' in head:
        return "linux"
    # Docker
    if '"timeNano"' in head or '"actor"' in head:
        return "container"
    # ECS / GOAD / Winlogbeat
    if '"@metadata"' in head or '"winlog"' in head or '"agent"' in head:
        return "goad"
    # Mordor
    if '"InitiatingProcessCommandLine"' in head or '"ChildProcessName"' in head:
        return "mordor"
    # Generic Winlogbeat
    if '"EventID"' in head and '"Computer"' in head:
        return "goad"
    return None



def _is_csv(head: str) -> bool:
    """Check if content looks like a delimited CSV."""
    try:
        sample = head.splitlines()[0]
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t ")
        return dialect is not None
    except Exception:
        return False


def detect_adapter(filepath: Path) -> tuple[str, type[BaseAdapter]]:
    """
    Detect the source type and return (source_type, AdapterClass).

    Parameters
    ----------
    filepath: path to the log file

    Returns
    -------
    Tuple of (source_type_string, AdapterClass)
    """
    ext = filepath.suffix.lower()

    # 1. Extension-based detection (highest priority)
    if ext == ".evtx":
        return "evtx", EvtxAdapter

    # 2. Read first bytes
    head = _read_head(filepath)

    if head == "__EVTX_BINARY__":
        return "evtx", EvtxAdapter

    if not head.strip():
        log.warning("universal_adapter_empty_file", filepath=str(filepath))
        return "syslog", SyslogAdapter  # won't crash on empty

    first_line = head.splitlines()[0].strip() if head.splitlines() else ""

    # 3. XML/EVTX export
    if first_line.startswith("<?xml") or first_line.startswith("<Events>"):
        return "evtx", EvtxAdapter

    # 4. CEF
    if "CEF:0" in first_line or "CEF:1" in first_line:
        return "cef", CefAdapter

    # 5. JSON / JSONL
    if first_line.startswith("{") or first_line.startswith("["):
        source_type = _sniff_json_source(head)
        if source_type in ADAPTER_REGISTRY:
            return source_type, ADAPTER_REGISTRY[source_type]
        return "universal", DeepUniversalAdapter

    # 6. Syslog patterns
    if _SYSLOG_5424_RE.match(first_line):
        return "syslog", SyslogAdapter
    if _SYSLOG_3164_RE.match(first_line):
        return "syslog", SyslogAdapter

    # 7. LANL-style CSV/TSV (check for numeric fields like epoch timestamps)
    if ext in (".csv", ".tsv") or _is_csv(head):
        # Check for LANL auth.txt pattern: time,user@domain,pc,pc,auth_type,logon_type,success
        if re.search(r"^\d+,\w+@[\w.]+,", first_line):
            return "lanl", LanlAdapter
        return "universal", DeepUniversalAdapter

    # 8. Syslog-like plain text fallback
    if re.match(r"^\w{3}\s+\d", first_line):
        return "syslog", SyslogAdapter

    # 9. Last resort: DeepUniversalAdapter
    log.info(
        "universal_adapter_using_deep_fallback",
        filepath=str(filepath),
        first_chars=first_line[:80],
    )
    return "universal", DeepUniversalAdapter


class UniversalAdapter(BaseAdapter):
    """
    Auto-detecting universal log adapter.

    Sniffs the file format and delegates to the appropriate specific adapter.
    This is the preferred entry point when the log source is unknown.

    Example
    -------
    >>> adapter = UniversalAdapter()
    >>> events = list(adapter.parse(Path("mystery_log.log")))
    """

    SOURCE_TYPE = "universal"

    def __init__(self) -> None:
        super().__init__()
        self._detected_source_type: str | None = None
        self._delegate: BaseAdapter | None = None

    @property
    def detected_source_type(self) -> str | None:
        """The source type detected after parsing. Available after parse() is called."""
        return self._detected_source_type

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Auto-detect format and yield CanonicalEvent objects."""
        source_type, adapter_cls = detect_adapter(filepath)
        self._detected_source_type = source_type
        self._delegate = adapter_cls()

        log.info(
            "universal_adapter_detected",
            filepath=str(filepath),
            detected_source_type=source_type,
            adapter=adapter_cls.__name__,
        )

        yield from self._delegate.parse(filepath)

        # Propagate skip stats from delegate
        self._skip_count += self._delegate.skip_count
        for reason, count in self._delegate.skip_reasons.items():
            self._skip_reasons[reason] += count
