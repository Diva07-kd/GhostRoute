"""
GhostRoute — Threat Intelligence IOC Lookup
=============================================
Offline-first threat intelligence module that scores events based on
Indicators of Compromise (IOCs) from public OSINT sources.

Design:
  - Ships with a bundled IOC list (CSV) seeded from public threat feeds
  - Optional live enrichment via AbuseIPDB, OTX, MISP (if API keys configured)
  - Produces a normalized ThreatScore (0.0–1.0) per event
  - Score is used as a feature in the Confidence Engine

IOC categories:
  - Malicious IPs (known C2, Tor exits, scanners)
  - Malicious domains (phishing, malware distribution)
  - Known malware hashes (MD5, SHA1, SHA256)
  - Known bad user agents / command patterns

Usage:
    lookup = ThreatIntelLookup()
    lookup.load(Path("data/ioc_list.csv"))
    score = lookup.score_event(canonical_event)
"""

from __future__ import annotations

import csv
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import structlog

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class ThreatScore:
    """Threat intelligence score for a single event."""

    event_id: str
    score: float  # 0.0 = clean, 1.0 = confirmed malicious
    matched_iocs: list[str] = field(default_factory=list)
    is_malicious: bool = False

    def __post_init__(self) -> None:
        self.is_malicious = self.score >= 0.7


# ---------------------------------------------------------------------------
# Built-in IOC seed patterns
# ---------------------------------------------------------------------------

# Known malicious IP ranges (CIDR) — public threat intel
_BUILTIN_MALICIOUS_CIDRS = [
    "0.0.0.0/8",          # RFC 1122 — unroutable, suspicious in logs
    "10.0.0.0/8",         # Private (note: in real logs, private IPs are normal)
    "169.254.0.0/16",     # Link-local — suspicious as destination
    "192.0.2.0/24",       # TEST-NET (RFC 5737)
    "198.51.100.0/24",    # TEST-NET
    "203.0.113.0/24",     # TEST-NET
    "240.0.0.0/4",        # Reserved — definitely suspicious
]

# Known malicious User-Agent patterns
_BUILTIN_BAD_UA_PATTERNS = [
    re.compile(r"(?:nmap|masscan|zmap|nikto|sqlmap|nuclei|metasploit)", re.I),
    re.compile(r"(?:python-requests/0\.|python-urllib|curl/[\d.]+\s*$)", re.I),
    re.compile(r"(?:zgrab|shodan|censys|shodan\.io)", re.I),
    re.compile(r"(?:paros|burpsuite|acunetix|nessus)", re.I),
]

# Known suspicious command line patterns (for process events)
_BUILTIN_SUSPICIOUS_CMDLINE = [
    re.compile(r"(?:mimikatz|sekurlsa|lsadump|wdigest)", re.I),
    re.compile(r"(?:invoke-expression|iex\s*\(|downloadstring)", re.I),
    re.compile(r"(?:-enc(?:odedcommand)?|-e\s+[A-Za-z0-9+/]{20})", re.I),
    re.compile(r"(?:psexec|wmic\s+.*process\s+call\s+create)", re.I),
    re.compile(r"(?:net\s+user\s+.*\s+/add|net\s+localgroup\s+administrators)", re.I),
    re.compile(r"(?:reg\s+save|reg\s+export).*(?:sam|system|security)", re.I),
    re.compile(r"(?:ntdsutil|diskshadow|vssadmin)", re.I),
    re.compile(r"(?:whoami\s*/priv|whoami\s*/all)", re.I),
    re.compile(r"(?:certutil.*-decode|-urlcache|-f\s+http)", re.I),
    re.compile(r"(?:bitsadmin.*transfer|mshta.*http)", re.I),
]

# Suspicious process names (for process_create events)
_BUILTIN_SUSPICIOUS_PROCESSES = {
    "mimikatz.exe", "procdump.exe", "wce.exe", "fgdump.exe",
    "pwdump.exe", "gsecdump.exe", "lsadump.exe",
    "mshta.exe",  # can be used maliciously
    "regsvr32.exe", "rundll32.exe",  # living-off-the-land
    "wscript.exe", "cscript.exe",
    "certutil.exe", "bitsadmin.exe",
    "psexec.exe", "psexecsvc.exe",
}


class ThreatIntelLookup:
    """
    Offline-first IOC lookup engine.

    Loaded from a CSV file with columns:
        type, value, score, description

    Types: ip, domain, hash, useragent

    Scores:
        1.0 = confirmed malicious (known C2, confirmed malware)
        0.7 = high confidence malicious
        0.5 = suspicious / unconfirmed
        0.3 = low signal

    Falls back to built-in heuristics if IOC list is not loaded.
    """

    def __init__(self) -> None:
        self._ip_set: dict[str, float] = {}
        self._domain_set: dict[str, float] = {}
        self._hash_set: dict[str, float] = {}
        self._loaded_count = 0
        self._malicious_networks: list[tuple[ipaddress.IPv4Network, float]] = []
        self._load_builtin_ranges()

    def _load_builtin_ranges(self) -> None:
        """Load the built-in reserved/suspicious IP ranges."""
        for cidr in _BUILTIN_MALICIOUS_CIDRS:
            try:
                net = ipaddress.IPv4Network(cidr, strict=False)
                # Private/TEST-NET ranges get lower scores — they're suspicious in internet-facing logs
                score = 0.4 if cidr.startswith(("10.", "192.168.", "172.")) else 0.6
                self._malicious_networks.append((net, score))
            except ValueError:
                pass

    def load(self, ioc_csv_path: Path) -> int:
        """
        Load IOCs from a CSV file.

        CSV format: type,value,score,description
        Returns the number of IOCs loaded.
        """
        if not ioc_csv_path.exists():
            log.warning("ioc_csv_not_found", path=str(ioc_csv_path))
            return 0

        count = 0
        with open(ioc_csv_path, encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                ioc_type = (row.get("type") or "").strip().lower()
                value = (row.get("value") or "").strip().lower()
                try:
                    score = float(row.get("score") or 0.7)
                except ValueError:
                    score = 0.7

                if not value:
                    continue

                if ioc_type == "ip":
                    self._ip_set[value] = max(score, self._ip_set.get(value, 0.0))
                elif ioc_type in ("domain", "hostname", "fqdn"):
                    self._domain_set[value] = max(score, self._domain_set.get(value, 0.0))
                elif ioc_type in ("hash", "md5", "sha1", "sha256"):
                    self._hash_set[value] = max(score, self._hash_set.get(value, 0.0))
                count += 1

        self._loaded_count = count
        log.info("ioc_list_loaded", count=count, path=str(ioc_csv_path))
        return count

    # ------------------------------------------------------------------
    # IP scoring
    # ------------------------------------------------------------------

    def _score_ip(self, ip_str: str) -> tuple[float, list[str]]:
        """Score a single IP address."""
        ip_str = ip_str.strip().lower()
        matched: list[str] = []

        # Exact match in loaded IOCs
        if ip_str in self._ip_set:
            matched.append(f"known_malicious_ip:{ip_str}")
            return self._ip_set[ip_str], matched

        # Network range check
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
            for net, score in self._malicious_networks:
                if ip_obj in net:
                    matched.append(f"reserved_range:{net}")
                    return score, matched
        except (ValueError, ipaddress.AddressValueError):
            pass  # IPv6 or invalid

        return 0.0, []

    # ------------------------------------------------------------------
    # Domain scoring
    # ------------------------------------------------------------------

    def _score_domain(self, domain: str) -> tuple[float, list[str]]:
        """Score a domain/hostname."""
        domain = domain.strip().lower().rstrip(".")
        matched: list[str] = []

        # Exact match
        if domain in self._domain_set:
            matched.append(f"known_malicious_domain:{domain}")
            return self._domain_set[domain], matched

        # Parent domain match (e.g., evil.com matches sub.evil.com)
        parts = domain.split(".")
        for i in range(len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self._domain_set:
                matched.append(f"known_malicious_domain_parent:{parent}")
                return self._domain_set[parent] * 0.9, matched

        # DGA heuristic: high entropy random-looking domain
        if len(domain.split(".")[0]) > 20 and re.match(r"^[a-z0-9]+$", domain.split(".")[0]):
            matched.append(f"possible_dga_domain:{domain}")
            return 0.4, matched

        return 0.0, []

    # ------------------------------------------------------------------
    # Command line scoring
    # ------------------------------------------------------------------

    def _score_cmdline(self, cmdline: str) -> tuple[float, list[str]]:
        """Score a command line string against known-bad patterns."""
        matched: list[str] = []
        max_score = 0.0

        for i, pat in enumerate(_BUILTIN_SUSPICIOUS_CMDLINE):
            if pat.search(cmdline):
                matched.append(f"suspicious_cmdline_pattern_{i}")
                max_score = max(max_score, 0.85)

        for i, pat in enumerate(_BUILTIN_BAD_UA_PATTERNS):
            if pat.search(cmdline):
                matched.append(f"bad_user_agent_{i}")
                max_score = max(max_score, 0.6)

        return max_score, matched

    # ------------------------------------------------------------------
    # Process name scoring
    # ------------------------------------------------------------------

    def _score_process(self, process_name: str) -> tuple[float, list[str]]:
        """Score a process name."""
        proc = process_name.strip().lower().split("\\")[-1]  # basename
        if proc in _BUILTIN_SUSPICIOUS_PROCESSES:
            return 0.75, [f"known_tool:{proc}"]
        return 0.0, []

    # ------------------------------------------------------------------
    # Main scoring entry point
    # ------------------------------------------------------------------

    def score_event(self, event: "CanonicalEvent") -> ThreatScore:
        """
        Compute a ThreatScore for a CanonicalEvent.

        Checks:
         1. Source entity IP reputation
         2. Destination entity IP/domain reputation
         3. Command line against known-bad patterns
         4. Process name against known attack tools

        Returns ThreatScore with aggregated score and match explanations.
        """
        all_matched: list[str] = []
        scores: list[float] = []

        # Score source entity (may be IP or hostname)
        if event.src_entity:
            ip_score, ip_matched = self._score_ip(event.src_entity)
            if ip_score > 0:
                scores.append(ip_score)
                all_matched.extend(ip_matched)
            dom_score, dom_matched = self._score_domain(event.src_entity)
            if dom_score > 0:
                scores.append(dom_score)
                all_matched.extend(dom_matched)

        # Score destination entity
        if event.dst_entity:
            ip_score, ip_matched = self._score_ip(event.dst_entity)
            if ip_score > 0:
                scores.append(ip_score)
                all_matched.extend(ip_matched)
            dom_score, dom_matched = self._score_domain(event.dst_entity)
            if dom_score > 0:
                scores.append(dom_score)
                all_matched.extend(dom_matched)

        # Score command line
        if event.command_line:
            cmd_score, cmd_matched = self._score_cmdline(event.command_line)
            if cmd_score > 0:
                scores.append(cmd_score)
                all_matched.extend(cmd_matched)

        # Score process name
        if event.process_name:
            proc_score, proc_matched = self._score_process(event.process_name)
            if proc_score > 0:
                scores.append(proc_score)
                all_matched.extend(proc_matched)

        # Aggregate: take max score, capped at 1.0
        final_score = min(max(scores) if scores else 0.0, 1.0)

        return ThreatScore(
            event_id=event.event_id,
            score=final_score,
            matched_iocs=all_matched,
        )
