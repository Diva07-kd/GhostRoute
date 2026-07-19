"""
fetch_sample_data.py — GhostRoute Phase 1 sample data generator.

This script generates synthetic-but-realistic sample fixture files for all
four GhostRoute log source types. It does NOT download live data during
test runs — all fixtures are generated locally so tests work offline.

Usage
-----
  python scripts/fetch_sample_data.py

Output
------
  tests/fixtures/sample_lanl_redteam.txt   — LANL redteam format (labeled)
  tests/fixtures/sample_lanl_auth.txt      — LANL auth format
  tests/fixtures/sample_lanl_proc.txt      — LANL proc format
  tests/fixtures/sample.evtx.json         — EVTX JSON export format
  tests/fixtures/sample_mordor.json        — Mordor Winlogbeat JSONL
  tests/fixtures/sample_goad.json          — GOAD Winlogbeat ECS JSON

Data sources and licenses
-------------------------
  LANL format:
    Based on: Turcotte, M. et al. (2018). "Unified Host and Network Dataset."
    URL: https://csr.lanl.gov/data/2017/
    License: Freely available for research use with citation.
    Note: These are SYNTHETIC samples matching the LANL CSV schema.
          Do not redistribute as real LANL data.

  Mordor format:
    Based on: Rodriguez, R. & Cyb3rWard0g (2020). "The Mordor Project."
    URL: https://github.com/OTRF/mordor
    License: Creative Commons Attribution 4.0 (CC-BY-4.0)
    Note: SYNTHETIC data matching Mordor's Winlogbeat export schema.

  GOAD format:
    Based on: Orange-Cyberdefense (2023). "GOAD — Game of Active Directory."
    URL: https://github.com/Orange-Cyberdefense/GOAD
    License: MIT
    Note: SYNTHETIC data matching GOAD's Winlogbeat ECS export schema.

  EVTX format:
    Based on: Microsoft Windows Event Log schema (public documentation).
    Synthetic events matching common Security and Sysmon event IDs.
"""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

FIXTURES_DIR = Path(__file__).parent.parent / "tests" / "fixtures"
FIXTURES_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
USERS = [
    "U6@DOM1",
    "U20@DOM1",
    "U31@DOM1",
    "U88@DOM1",
    "U99@DOM1",
    "U45@DOM1",
    "U77@DOM1",
    "U12@DOM1",
    "U33@DOM1",
    "U55@DOM1",
]
COMPUTERS = ["C1066", "C625", "C810", "C920", "C310", "C111", "C420", "C585", "C561", "C1709"]
AUTH_TYPES = ["Kerberos", "NTLM"]
LOGON_TYPES = ["Network", "Interactive", "RemoteInteractive"]
ORIENTS = ["LogOn", "LogOff", "TGT", "TGS"]
TECHNIQUES = ["PassTheHash", "PassTheTicket", "OverPassTheHash", "GoldenTicket", "SilverTicket"]
PROCESSES = [
    "cmd.exe",
    "powershell.exe",
    "psexec.exe",
    "wmiexec.py",
    "lsass.exe",
    "net.exe",
    "mimikatz.exe",
    "python.exe",
    "mshta.exe",
    "regsvr32.exe",
]

BASE_EPOCH = 1071160  # LANL uses arbitrary epoch seconds


def rand_epoch(n: int = 0) -> int:
    return BASE_EPOCH + n * random.randint(30, 300)


def rand_ts(start: datetime, offset_seconds: int = 0) -> datetime:
    return start + timedelta(seconds=offset_seconds)


def rand_ts_str(start: datetime, offset_seconds: int = 0) -> str:
    return rand_ts(start, offset_seconds).strftime("%Y-%m-%dT%H:%M:%S.000Z")


# ---------------------------------------------------------------------------
# LANL redteam.txt — labeled attacker events
# ---------------------------------------------------------------------------
def generate_lanl_redteam(n: int = 50) -> str:
    """Generate n synthetic LANL redteam events."""
    lines = []
    epoch = BASE_EPOCH
    attacker = "U6@DOM1"
    for i in range(n):
        epoch += random.randint(10, 600)
        src = attacker
        dst_computer = random.choice(COMPUTERS)
        dst = f"{attacker}@{dst_computer}"
        src_comp = COMPUTERS[i % len(COMPUTERS)]
        auth_type = random.choice(AUTH_TYPES)
        logon_type = "Network"
        orient = random.choice(ORIENTS)
        label = random.choice(TECHNIQUES)
        lines.append(
            f"{epoch},{src},{dst},{src_comp},{dst_computer},{auth_type},{logon_type},{orient},{label}"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# LANL auth.txt — all authentication events
# ---------------------------------------------------------------------------
def generate_lanl_auth(n: int = 200) -> str:
    """Generate n synthetic LANL auth events (mix of success/fail)."""
    lines = []
    epoch = BASE_EPOCH
    for _i in range(n):
        epoch += random.randint(1, 120)
        src_user = random.choice(USERS)
        dst_user = random.choice(USERS)
        src_comp = random.choice(COMPUTERS)
        dst_comp = random.choice(COMPUTERS)
        auth_type = random.choice(AUTH_TYPES)
        logon_type = random.choice(LOGON_TYPES)
        orient = random.choice(ORIENTS)
        result = "Fail" if random.random() < 0.1 else "Success"
        lines.append(
            f"{epoch},{src_user},{dst_user},{src_comp},{dst_comp},"
            f"{auth_type},{logon_type},{orient},{result}"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# LANL proc.txt — process execution events
# ---------------------------------------------------------------------------
def generate_lanl_proc(n: int = 100) -> str:
    """Generate n synthetic LANL proc events."""
    lines = []
    epoch = BASE_EPOCH
    for i in range(n):
        epoch += random.randint(1, 60)
        user = random.choice(USERS)
        computer = random.choice(COMPUTERS)
        process = random.choice(PROCESSES)
        event_type = "Start" if i % 2 == 0 else "End"
        lines.append(f"{epoch},{user},{computer},{process},{event_type}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# EVTX JSON export
# ---------------------------------------------------------------------------
EVTX_EVENT_IDS = [4624, 4625, 4688, 4768, 4769, 4697, 1, 3, 10]


def generate_evtx_json(n: int = 100) -> str:
    """Generate n synthetic EVTX JSON records."""
    start = datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC)
    records = []
    for i in range(n):
        event_id = random.choice(EVTX_EVENT_IDS)
        ts = rand_ts_str(start, i * 30)
        computer = f"WS{random.randint(1,20):02d}.corp.local"
        src_user = random.choice(USERS).split("@")[0]
        dst_user = random.choice(USERS).split("@")[0]

        if event_id in (4624, 4625):
            event_data = {
                "SubjectUserName": "SYSTEM",
                "TargetUserName": dst_user,
                "LogonType": str(random.choice([2, 3, 10])),
                "WorkstationName": computer.split(".")[0],
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
                "IpAddress": f"192.168.1.{random.randint(10, 254)}",
            }
        elif event_id == 4688:
            event_data = {
                "SubjectUserName": src_user,
                "NewProcessName": f"C:\\Windows\\System32\\{random.choice(PROCESSES)}",
                "ParentProcessName": "C:\\Windows\\explorer.exe",
                "CommandLine": f"{random.choice(PROCESSES)} /c whoami",
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
        elif event_id in (4768, 4769):
            event_data = {
                "TargetUserName": dst_user,
                "TargetDomainName": "CORP",
                "ServiceName": "krbtgt",
                "IpAddress": f"192.168.1.{random.randint(10, 254)}",
                "ResultCode": "0x0",
            }
        elif event_id == 4697:
            event_data = {
                "SubjectUserName": src_user,
                "ServiceName": "PSEXESVC",
                "ServiceFileName": "C:\\Windows\\PSEXESVC.exe",
                "ServiceType": "0x10",
            }
        elif event_id == 1:  # Sysmon ProcessCreate
            event_data = {
                "User": f"CORP\\{src_user}",
                "Image": f"C:\\Tools\\{random.choice(PROCESSES)}",
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"{random.choice(PROCESSES)} arg1 arg2",
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
        elif event_id == 3:  # Sysmon NetworkConnect
            event_data = {
                "User": f"CORP\\{src_user}",
                "Image": "C:\\Tools\\lateral.exe",
                "DestinationHostname": f"WS{random.randint(1,20):02d}.corp.local",
                "DestinationIp": f"192.168.1.{random.randint(10, 254)}",
                "DestinationPort": str(random.choice([445, 3389, 5985, 80])),
                "Protocol": "tcp",
            }
        else:  # 10 — Sysmon ProcessAccess
            event_data = {
                "User": f"CORP\\{src_user}",
                "SourceImage": "C:\\Tools\\mimikatz.exe",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            }

        records.append(
            {
                "EventID": str(event_id),
                "TimeCreated": ts,
                "Computer": computer,
                "EventData": event_data,
            }
        )

    return json.dumps(records, indent=2)


# ---------------------------------------------------------------------------
# Mordor JSON (Winlogbeat format)
# ---------------------------------------------------------------------------
MORDOR_EVENT_IDS = [4624, 4625, 4688, 4768, 4769, 1, 3]
MORDOR_TECHNIQUES = ["T1550.002", "T1059.003", "T1003.001", "T1021.002", "T1558.003"]


def generate_mordor_json(n: int = 100) -> str:
    start = datetime(2024, 1, 10, 14, 0, 0, tzinfo=UTC)
    records = []
    for i in range(n):
        event_id = random.choice(MORDOR_EVENT_IDS)
        ts = rand_ts_str(start, i * 45)
        computer = f"VICTIM{random.randint(1,5):02d}.lab.local"
        src_user = random.choice(USERS).split("@")[0]
        technique = random.choice(MORDOR_TECHNIQUES)

        if event_id in (4624, 4625):
            event_data = {
                "SubjectUserName": f"{computer.split('.')[0]}$",
                "TargetUserName": src_user,
                "LogonType": "3",
                "WorkstationName": "ATTACKER",
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
        elif event_id == 4688:
            event_data = {
                "SubjectUserName": src_user,
                "NewProcessName": f"C:\\Windows\\System32\\{random.choice(PROCESSES)}",
                "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"{random.choice(PROCESSES)} /c net user /domain",
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
        elif event_id in (4768, 4769):
            event_data = {
                "TargetUserName": src_user,
                "ServiceName": "krbtgt",
                "IpAddress": f"10.0.0.{random.randint(10, 100)}",
                "ResultCode": "0x0",
            }
        elif event_id == 1:
            event_data = {
                "User": f"LAB\\{src_user}",
                "Image": f"C:\\Tools\\{random.choice(PROCESSES)}",
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"{random.choice(PROCESSES)} sekurlsa::logonpasswords",
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
        else:  # 3 — Sysmon NetworkConnect
            event_data = {
                "User": f"LAB\\{src_user}",
                "Image": "C:\\Tools\\lateral.exe",
                "DestinationHostname": f"VICTIM{random.randint(1,5):02d}.lab.local",
                "DestinationIp": f"10.0.0.{random.randint(10, 100)}",
                "DestinationPort": "445",
            }

        records.append(
            {
                "@timestamp": ts,
                "winlog": {
                    "event_id": event_id,
                    "computer_name": computer,
                    "channel": "Security",
                    "event_data": event_data,
                    "user": {"name": src_user, "domain": "LAB"},
                },
                "host": {"name": computer},
                "tags": [technique],
                "metadata": {"attack_technique": technique},
            }
        )
    return json.dumps(records, indent=2)


# ---------------------------------------------------------------------------
# GOAD JSON (Winlogbeat ECS format)
# ---------------------------------------------------------------------------
GOAD_USERS = ["jon.snow", "cersei.lannister", "tywin.lannister", "daenerys.targaryen", "arya.stark"]
GOAD_COMPUTERS = [
    "DC01.sevenkingdoms.local",
    "WINTERFELL.sevenkingdoms.local",
    "MEEREEN.essos.local",
    "DC02.north.sevenkingdoms.local",
    "CASTLEROCK.sevenkingdoms.local",
]
GOAD_DOMAINS = ["SEVENKINGDOMS", "NORTH", "ESSOS"]


def generate_goad_json(n: int = 100) -> str:
    start = datetime(2024, 2, 20, 9, 0, 0, tzinfo=UTC)
    records = []
    GOAD_EVENT_IDS = [4624, 4625, 4688, 4768, 4769, 1, 3]
    for i in range(n):
        event_id = random.choice(GOAD_EVENT_IDS)
        ts = rand_ts_str(start, i * 60)
        computer = random.choice(GOAD_COMPUTERS)
        src_user = random.choice(GOAD_USERS)
        domain = random.choice(GOAD_DOMAINS)
        src_ip = f"10.10.10.{random.randint(10, 50)}"

        if event_id in (4624, 4625):
            event_data = {
                "SubjectUserName": f"{computer.split('.')[0]}$",
                "TargetUserName": src_user,
                "LogonType": str(random.choice([2, 3])),
                "WorkstationName": computer.split(".")[0],
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
            winlog_user = {"name": src_user, "domain": domain}
        elif event_id == 4688:
            event_data = {
                "SubjectUserName": src_user,
                "NewProcessName": f"C:\\Windows\\System32\\{random.choice(PROCESSES)}",
                "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": 'net group "Domain Admins" /domain',
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
            winlog_user = {"name": src_user, "domain": domain}
        elif event_id in (4768, 4769):
            event_data = {
                "TargetUserName": src_user,
                "TargetDomainName": domain,
                "ServiceName": "krbtgt",
                "IpAddress": src_ip,
                "ResultCode": "0x0",
            }
            winlog_user = {}
        elif event_id == 1:
            event_data = {
                "User": f"{domain}\\{src_user}",
                "Image": f"C:\\Tools\\{random.choice(PROCESSES)}",
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"{random.choice(PROCESSES)} /c whoami /all",
                "LogonId": hex(random.randint(0x1000, 0xFFFF)),
            }
            winlog_user = {"name": src_user, "domain": domain}
        else:  # 3 — Sysmon NetworkConnect
            dst_computer = random.choice([c for c in GOAD_COMPUTERS if c != computer])
            event_data = {
                "User": f"{domain}\\{src_user}",
                "Image": "C:\\Windows\\System32\\net.exe",
                "DestinationHostname": dst_computer,
                "DestinationIp": f"10.10.10.{random.randint(10, 50)}",
                "DestinationPort": str(random.choice([445, 3389, 5985])),
            }
            winlog_user = {"name": src_user, "domain": domain}

        records.append(
            {
                "@timestamp": ts,
                "winlog": {
                    "event_id": event_id,
                    "computer_name": computer,
                    "channel": "Security",
                    "event_data": event_data,
                    "user": winlog_user,
                },
                "host": {"name": computer, "ip": [src_ip]},
                "event": {"code": str(event_id), "category": ["authentication"]},
                "tags": ["goad", domain.lower()],
            }
        )
    return json.dumps(records, indent=2)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    random.seed(42)  # reproducible fixtures

    files = {
        "sample_lanl_redteam.txt": generate_lanl_redteam(50),
        "sample_lanl_auth.txt": generate_lanl_auth(200),
        "sample_lanl_proc.txt": generate_lanl_proc(100),
        "sample.evtx.json": generate_evtx_json(100),
        "sample_mordor.json": generate_mordor_json(100),
        "sample_goad.json": generate_goad_json(100),
    }

    for filename, content in files.items():
        path = FIXTURES_DIR / filename
        path.write_text(content, encoding="utf-8")
        print(f"  ✓ Written: {path} ({len(content):,} bytes)")

    print(f"\nAll fixtures written to: {FIXTURES_DIR}")
    print("Run tests with: pytest")


if __name__ == "__main__":
    main()
