"""
GhostRoute — LANL Dataset Adapter
====================================
Parses the Los Alamos National Laboratory (LANL) Unified Host and Network
Dataset — specifically the three files used for lateral-movement research:

  redteam.txt   — labeled red-team (attacker) events with ground-truth labels
  auth.txt      — authentication events (all users, benign + malicious)
  proc.txt      — process execution events

Dataset reference:
  Turcotte, M. et al. (2018). "Unified Host and Network Dataset."
  https://csr.lanl.gov/data/2017/
  License: Freely available for research use. Citation required.

Field mapping — redteam.txt
------------------------------
  time          → timestamp  (Unix epoch seconds, UTC)
  user@src_comp → src_entity (user@host string)
  user@dst_comp → dst_entity
  src_comp      → extra["src_comp"]
  dst_comp      → extra["dst_comp"]
  auth_type     → extra["auth_type"]
  logon_type    → extra["logon_type"]
  orient        → extra["orient"]  (TGT / TGS / LogOn / LogOff)
  label         → technique_label  ← GROUND TRUTH for ML training

Field mapping — auth.txt
--------------------------
  time          → timestamp
  src_user      → src_entity
  dst_user      → dst_entity
  src_computer  → extra["src_comp"]
  dst_computer  → extra["dst_comp"]
  auth_type     → extra["auth_type"]
  logon_type    → extra["logon_type"]
  orient        → extra["orient"]
  result        → extra["result"]   (Success / Fail)
  (no label)    → technique_label = None

Field mapping — proc.txt
--------------------------
  time          → timestamp
  user          → src_entity
  computer      → extra["computer"]
  process_name  → process_name
  event_type    → event_type  (mapped: "Start"→process_create, "End"→other)
"""

from __future__ import annotations

import csv
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import structlog

from ghostroute.adapters.base import BaseAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# LANL orient → EventType mapping
# ---------------------------------------------------------------------------
_ORIENT_TO_EVENT_TYPE: dict[str, EventType] = {
    "LogOn": EventType.logon,
    "LogOff": EventType.other,
    "TGT": EventType.kerberos_auth,
    "TGS": EventType.kerberos_auth,
    "AuthMap": EventType.logon,
}

# auth result → EventType override (failed logons are high-signal)
_FAIL_RESULTS = {"Fail", "Failure", "fail", "failure"}


def _epoch_to_utc(seconds: str) -> datetime:
    """Convert LANL epoch-second string to UTC-aware datetime."""
    return datetime.fromtimestamp(int(seconds), tz=UTC)


class LanlAdapter(BaseAdapter):
    """
    Adapter for all three LANL dataset file formats.

    Auto-detects format by inspecting the header row or field count.
    Can also be forced to a specific format via the `fmt` constructor arg.

    Usage
    -----
    ::

        adapter = LanlAdapter()
        for event in adapter.parse(Path("redteam.txt")):
            print(event)
    """

    # LANL files can be very large (redteam.txt ~12 MB; auth.txt ~4 GB).
    # We parse line-by-line so memory usage is O(1) per file.

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Stream CanonicalEvent objects from a LANL dataset file."""
        filepath.suffix.lower()
        name = filepath.name.lower()

        # Detect format from filename hints
        if "redteam" in name:
            yield from self._parse_redteam(filepath)
        elif "proc" in name:
            yield from self._parse_proc(filepath)
        else:
            # Default: auth format (auth.txt, or any unknown LANL file)
            yield from self._parse_auth(filepath)

    # ------------------------------------------------------------------
    # redteam.txt parser
    # ------------------------------------------------------------------
    def _parse_redteam(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """
        Parse redteam.txt — labeled attacker events.

        Format (no header, comma-separated):
          time,user@src,user@dst,src_comp,dst_comp,auth_type,logon_type,orient,label

        The `label` column is the MITRE/attack technique string — this is the
        ground-truth signal used for ML model training in Phase 3.
        """
        log.info("lanl_redteam_parse_start", path=str(filepath))

        with open(filepath, newline="", encoding="utf-8", errors="replace") as fh:
            for lineno, row in enumerate(csv.reader(fh), start=1):
                try:
                    if len(row) >= 9:
                        (
                            time_str,
                            user_src,
                            user_dst,
                            src_comp,
                            dst_comp,
                            auth_type,
                            logon_type,
                            orient,
                            label,
                        ) = (row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8])
                        event_type = _ORIENT_TO_EVENT_TYPE.get(orient, EventType.other)
                        tech_label = label.strip() if label.strip() else None
                        extra_fields = {
                            "src_comp": src_comp,
                            "dst_comp": dst_comp,
                            "auth_type": auth_type,
                            "logon_type": logon_type,
                            "orient": orient,
                            "lanl_format": "redteam",
                        }
                    elif len(row) >= 4:
                        time_str = row[0]
                        user_src = row[1]
                        src_comp = row[2]
                        dst_comp = row[3]
                        user_dst = None
                        event_type = EventType.logon
                        tech_label = "T1021.002"  # Default technique for real LANL compromises
                        extra_fields = {
                            "src_comp": src_comp,
                            "dst_comp": dst_comp,
                            "lanl_format": "redteam_real",
                        }
                    else:
                        self._skip("redteam_too_few_columns")
                        log.warning("lanl_skip", lineno=lineno, reason="too_few_columns", row=row)
                        continue

                    yield CanonicalEvent(
                        timestamp=_epoch_to_utc(time_str),
                        source_type="lanl",
                        src_entity=user_src or src_comp,
                        dst_entity=user_dst or dst_comp or None,
                        event_type=event_type,
                        technique_label=tech_label,
                        extra=extra_fields,
                    )

                except ValueError as exc:
                    self._skip(f"value_error:{exc}")
                    log.warning("lanl_skip", lineno=lineno, reason=str(exc))
                except Exception as exc:
                    self._skip(f"unexpected:{type(exc).__name__}")
                    log.error("lanl_skip_unexpected", lineno=lineno, exc_info=True)

        log.info("lanl_redteam_parse_done", skipped=self.skip_count)

    # ------------------------------------------------------------------
    # auth.txt parser
    # ------------------------------------------------------------------
    def _parse_auth(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """
        Parse auth.txt — all authentication events (benign + malicious).

        Format (no header, comma-separated):
          time,src_user,dst_user,src_comp,dst_comp,auth_type,logon_type,orient,result
        """
        log.info("lanl_auth_parse_start", path=str(filepath))

        # Load redteam timeline if present to enrich auth logs with attack labels
        redteam_set = set()
        redteam_path = filepath.parent / "redteam.txt"
        if redteam_path.exists():
            log.info("loading_redteam_timeline_for_enrichment", path=str(redteam_path))
            with open(redteam_path, newline="", encoding="utf-8", errors="replace") as rf:
                for r_row in csv.reader(rf):
                    if len(r_row) >= 9:
                        redteam_set.add((r_row[0], r_row[1], r_row[3], r_row[4]))
                    elif len(r_row) >= 4:
                        redteam_set.add((r_row[0], r_row[1], r_row[2], r_row[3]))

        with open(filepath, newline="", encoding="utf-8", errors="replace") as fh:
            for lineno, row in enumerate(csv.reader(fh), start=1):
                try:
                    if len(row) < 9:
                        self._skip("auth_too_few_columns")
                        log.warning("lanl_skip", lineno=lineno, reason="too_few_columns")
                        continue

                    (
                        time_str,
                        src_user,
                        dst_user,
                        src_comp,
                        dst_comp,
                        auth_type,
                        logon_type,
                        orient,
                        result,
                    ) = (row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8])

                    # Failed results → logon_failed event type
                    if result in _FAIL_RESULTS:
                        event_type = EventType.logon_failed
                    else:
                        event_type = _ORIENT_TO_EVENT_TYPE.get(orient, EventType.logon)

                    # Enrich label if it matches redteam timeline
                    key = (time_str, src_user, src_comp, dst_comp)
                    tech_label = "T1021.002" if key in redteam_set else None

                    yield CanonicalEvent(
                        timestamp=_epoch_to_utc(time_str),
                        source_type="lanl",
                        src_entity=src_user or src_comp,
                        dst_entity=dst_user or dst_comp or None,
                        event_type=event_type,
                        technique_label=tech_label,
                        extra={
                            "src_comp": src_comp,
                            "dst_comp": dst_comp,
                            "auth_type": auth_type,
                            "logon_type": logon_type,
                            "orient": orient,
                            "result": result,
                            "lanl_format": "auth",
                        },
                    )

                except ValueError as exc:
                    self._skip(f"value_error:{exc}")
                    log.warning("lanl_skip", lineno=lineno, reason=str(exc))
                except Exception as exc:
                    self._skip(f"unexpected:{type(exc).__name__}")
                    log.error("lanl_skip_unexpected", lineno=lineno, exc_info=True)

        log.info("lanl_auth_parse_done", skipped=self.skip_count)

    # ------------------------------------------------------------------
    # proc.txt parser
    # ------------------------------------------------------------------
    def _parse_proc(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """
        Parse proc.txt — process execution events.

        Format (no header, comma-separated):
          time,user,computer,process_name,event_type

        event_type in source: "Start" | "End"
        """
        log.info("lanl_proc_parse_start", path=str(filepath))

        with open(filepath, newline="", encoding="utf-8", errors="replace") as fh:
            for lineno, row in enumerate(csv.reader(fh), start=1):
                try:
                    if len(row) < 5:
                        self._skip("proc_too_few_columns")
                        log.warning("lanl_skip", lineno=lineno, reason="too_few_columns")
                        continue

                    time_str, user, computer, process_name, proc_event = (
                        row[0],
                        row[1],
                        row[2],
                        row[3],
                        row[4],
                    )

                    # "Start" → process_create; "End" → other (process termination)
                    event_type = (
                        EventType.process_create
                        if proc_event.strip() == "Start"
                        else EventType.other
                    )

                    yield CanonicalEvent(
                        timestamp=_epoch_to_utc(time_str),
                        source_type="lanl",
                        src_entity=user or computer,
                        dst_entity=None,
                        process_name=process_name.strip() if process_name.strip() else None,
                        event_type=event_type,
                        technique_label=None,
                        extra={
                            "computer": computer,
                            "proc_event": proc_event,
                            "lanl_format": "proc",
                        },
                    )

                except ValueError as exc:
                    self._skip(f"value_error:{exc}")
                    log.warning("lanl_skip", lineno=lineno, reason=str(exc))
                except Exception as exc:
                    self._skip(f"unexpected:{type(exc).__name__}")
                    log.error("lanl_skip_unexpected", lineno=lineno, exc_info=True)

        log.info("lanl_proc_parse_done", skipped=self.skip_count)
