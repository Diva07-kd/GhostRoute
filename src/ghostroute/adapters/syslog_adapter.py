"""
GhostRoute — Syslog Adapter
============================
Parses RFC 3164 and RFC 5424 syslog lines into CanonicalEvent objects.
Handles Linux auth.log, sshd, sudo, cron, su, and generic daemon events.

RFC 3164: <priority>Mmm dd HH:MM:SS hostname process[pid]: message
RFC 5424: <priority>version timestamp hostname appname procid msgid [structured] message
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import structlog

from ghostroute.adapters.base import BaseAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Syslog regex patterns
# ---------------------------------------------------------------------------

# RFC 3164: <134>Jul 19 12:34:56 hostname sshd[1234]: message
_RFC3164 = re.compile(
    r"^(?:<\d+>)?"                                    # optional PRI
    r"(?P<month>[A-Za-z]{3})\s+"                     # month
    r"(?P<day>\d{1,2})\s+"                           # day
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"               # time
    r"(?P<host>\S+)\s+"                              # hostname
    r"(?P<process>[^\[:]+)"                          # process name
    r"(?:\[(?P<pid>\d+)\])?"                         # optional PID
    r":\s*(?P<message>.*)$",                         # message
    re.DOTALL,
)

# RFC 5424: <165>1 2023-07-19T12:34:56Z hostname sshd 1234 - - message
_RFC5424 = re.compile(
    r"^<\d+>\d+\s+"                                  # PRI + version
    r"(?P<ts>\S+)\s+"                                # timestamp
    r"(?P<host>\S+)\s+"                              # hostname
    r"(?P<appname>\S+)\s+"                           # appname
    r"(?P<pid>\S+)\s+"                               # procid
    r"\S+\s+\S+\s+"                                  # msgid + structured
    r"(?P<message>.*)$",                             # message
    re.DOTALL,
)

# ---------------------------------------------------------------------------
# Keyword → EventType mapping
# ---------------------------------------------------------------------------
_SYSLOG_EVENT_PATTERNS: list[tuple[re.Pattern, EventType]] = [
    (re.compile(r"\b(accepted|session opened)\b", re.I), EventType.logon),
    (re.compile(r"\b(failed|invalid user|authentication failure|pam_unix.*failure)\b", re.I), EventType.logon_failed),
    (re.compile(r"\bsudo\b", re.I), EventType.process_create),
    (re.compile(r"\b(su:|su\b)", re.I), EventType.process_create),
    (re.compile(r"\bexec\b", re.I), EventType.process_create),
    (re.compile(r"\b(connection|connect)\b", re.I), EventType.network_connection),
    (re.compile(r"\b(install|service start)\b", re.I), EventType.service_install),
    (re.compile(r"\b(open|read|write|unlink)\b", re.I), EventType.file_access),
]

# Month abbrev → number
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _classify_message(message: str) -> EventType:
    """Classify syslog message text into an EventType."""
    for pattern, event_type in _SYSLOG_EVENT_PATTERNS:
        if pattern.search(message):
            return event_type
    return EventType.other


def _extract_user(message: str) -> str | None:
    """Try to extract a username from common syslog message patterns."""
    for pat in [
        re.compile(r"user[=:\s]+(\w[\w._-]*)", re.I),
        re.compile(r"for user (\w[\w._-]*)", re.I),
        re.compile(r"for (\w[\w._-]*) from", re.I),
        re.compile(r"as (\w[\w._-]*)", re.I),
        re.compile(r"Invalid user (\w[\w._-]*)", re.I),
    ]:
        m = pat.search(message)
        if m:
            return m.group(1)
    return None


def _extract_src_ip(message: str) -> str | None:
    """Try to extract source IP from syslog message."""
    pat = re.compile(r"from\s+([\d.]+)(?:\s+port\s+\d+)?", re.I)
    m = pat.search(message)
    return m.group(1) if m else None


def _parse_rfc3164_timestamp(month: str, day: str, time_str: str) -> datetime:
    """Parse RFC 3164 timestamp (no year — assume current year)."""
    now = datetime.now(UTC)
    try:
        month_num = _MONTHS.get(month.capitalize(), 1)
        h, mi, s = (int(x) for x in time_str.split(":"))
        return datetime(now.year, month_num, int(day), h, mi, s, tzinfo=UTC)
    except Exception:
        return now


class SyslogAdapter(BaseAdapter):
    """
    Parse RFC 3164 / RFC 5424 syslog files into CanonicalEvent objects.

    Suitable for: Linux auth.log, syslog, messages, secure, kern.log
    """

    SOURCE_TYPE = "syslog"

    def parse(self, filepath: Path) -> Iterator[CanonicalEvent]:
        """Yield CanonicalEvent for each syslog line."""
        with open(filepath, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    yield from self._parse_line(line, lineno)
                except Exception as exc:
                    self._skip(f"parse_error_line_{lineno}: {exc}")

    def _parse_line(self, line: str, lineno: int) -> Iterator[CanonicalEvent]:
        """Try RFC 5424 first, then RFC 3164, then generic fallback."""
        m5424 = _RFC5424.match(line)
        if m5424:
            yield self._from_5424(m5424)
            return

        m3164 = _RFC3164.match(line)
        if m3164:
            yield self._from_3164(m3164)
            return

        # Generic fallback — split on first colon pattern
        if ":" in line:
            yield self._from_generic(line)
            return

        self._skip(f"no_syslog_pattern_matched_line_{lineno}")

    def _from_5424(self, m: re.Match) -> CanonicalEvent:
        ts_raw = m.group("ts")
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        except Exception:
            ts = datetime.now(UTC)

        hostname = m.group("host") if m.group("host") != "-" else "unknown"
        appname = m.group("appname") if m.group("appname") != "-" else None
        message = m.group("message")

        user = _extract_user(message)
        src_ip = _extract_src_ip(message)
        event_type = _classify_message(message)

        return CanonicalEvent(
            event_id=str(uuid.uuid4()),
            source_type=self.SOURCE_TYPE,
            timestamp=ts,
            event_type=event_type,
            src_entity=user or src_ip or hostname,
            dst_entity=hostname,
            process_name=appname,
            command_line=message[:512] if message else None,
            raw={"message": message, "hostname": hostname, "appname": appname},
        )

    def _from_3164(self, m: re.Match) -> CanonicalEvent:
        ts = _parse_rfc3164_timestamp(m.group("month"), m.group("day"), m.group("time"))
        hostname = m.group("host")
        process = m.group("process").strip()
        message = m.group("message")

        user = _extract_user(message)
        src_ip = _extract_src_ip(message)
        event_type = _classify_message(message)

        return CanonicalEvent(
            event_id=str(uuid.uuid4()),
            source_type=self.SOURCE_TYPE,
            timestamp=ts,
            event_type=event_type,
            src_entity=user or src_ip or hostname,
            dst_entity=hostname,
            process_name=process,
            command_line=message[:512] if message else None,
            raw={"message": message, "hostname": hostname, "process": process},
        )

    def _from_generic(self, line: str) -> CanonicalEvent:
        """Fallback for lines that don't match standard syslog format."""
        parts = line.split(":", 1)
        message = parts[-1].strip() if len(parts) > 1 else line
        event_type = _classify_message(line)
        user = _extract_user(line)
        src_ip = _extract_src_ip(line)

        return CanonicalEvent(
            event_id=str(uuid.uuid4()),
            source_type=self.SOURCE_TYPE,
            timestamp=datetime.now(UTC),
            event_type=event_type,
            src_entity=user or src_ip or "unknown",
            dst_entity=None,
            command_line=message[:512] if message else None,
            raw={"raw_line": line},
        )
