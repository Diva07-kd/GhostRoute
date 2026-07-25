"""
GhostRoute — Generate Realistic Multi-Hop Attack Log File
=========================================================
Generates a raw GOAD-style JSON file containing a 4-hop lateral movement chain
surrounded by benign background authentication and process create events.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, UTC
from pathlib import Path

OUT_FILE = Path("datasets/attack_test_logs.json")
OUT_FILE.parent.mkdir(parents=True, exist_ok=True)


def main():
    random.seed(999)  # For reproducible test cases
    base_time = datetime(2026, 7, 23, 10, 0, 0, tzinfo=UTC)

    # Topologies
    dcs = ["CORP-DC-01", "CORP-DC-02"]
    sql_servers = ["CORP-SQL-PROD-01", "CORP-SQL-PROD-02"]
    workstations = [f"WKSTN-{i:03d}" for i in range(1, 20)]
    users = [f"user_{i}" for i in range(1, 30)]

    records = []

    # 1. Generate 100 Benign Background events
    for i in range(100):
        ts = base_time + timedelta(seconds=i * 60)
        src = random.choice(workstations)
        dst = random.choice(workstations + dcs + sql_servers)
        user = random.choice(users)
        
        # Ensure src != dst
        if src == dst:
            dst = dcs[0]

        # Benign Logon (4624) or Process Create (4688)
        is_logon = (i % 2 == 0)
        if is_logon:
            event_id = 4624
            event_data = {
                "SubjectUserName": "SYSTEM",
                "TargetUserName": user,
                "LogonType": "3",
                "WorkstationName": src,
                "LogonId": f"0x{2000+i:x}"
            }
        else:
            event_id = 4688
            event_data = {
                "SubjectUserName": user,
                "NewProcessName": "C:\\Windows\\System32\\svchost.exe",
                "ParentProcessName": "C:\\Windows\\System32\\services.exe",
                "CommandLine": "svchost.exe -k netsvcs",
                "LogonId": f"0x{2000+i:x}"
            }

        records.append({
            "@timestamp": ts.isoformat(),
            "winlog": {
                "event_id": event_id,
                "computer_name": dst,
                "channel": "Security",
                "event_data": event_data,
                "user": {"name": user, "domain": "CORP"}
            },
            "host": {"name": dst, "ip": [f"10.0.1.{20+i}"]},
            "event": {"code": str(event_id), "category": ["authentication" if is_logon else "process"]},
            "tags": ["goad", "corp"]
        })

    # 2. Inject 4-Hop Lateral Movement Attack Chain (occurring mid-timeline)
    # Hop 1: Compromised logon onto WKSTN-005 from external attacker
    attack_ts = base_time + timedelta(minutes=45)
    records.append({
        "@timestamp": attack_ts.isoformat(),
        "winlog": {
            "event_id": 4624,
            "computer_name": "WKSTN-005",
            "channel": "Security",
            "event_data": {
                "SubjectUserName": "attacker-pc$",
                "TargetUserName": "adm_compromised",
                "LogonType": "10",  # RDP logon type
                "WorkstationName": "attacker-pc",
                "LogonId": "0x5a1f1"
            },
            "user": {"name": "adm_compromised", "domain": "CORP"}
        },
        "host": {"name": "WKSTN-005", "ip": ["10.0.1.55"]},
        "event": {"code": "4624", "category": ["authentication"]},
        "tags": ["goad", "corp"]
    })

    # Hop 2: Credential dump via Mimikatz on WKSTN-005
    attack_ts += timedelta(seconds=45)
    records.append({
        "@timestamp": attack_ts.isoformat(),
        "winlog": {
            "event_id": 4688,
            "computer_name": "WKSTN-005",
            "channel": "Security",
            "event_data": {
                "SubjectUserName": "adm_compromised",
                "NewProcessName": "C:\\Windows\\temp\\mimikatz.exe",
                "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "mimikatz.exe sekurlsa::logonpasswords exit",
                "LogonId": "0x5a1f1"
            },
            "user": {"name": "adm_compromised", "domain": "CORP"}
        },
        "host": {"name": "WKSTN-005", "ip": ["10.0.1.55"]},
        "event": {"code": "4688", "category": ["process"]},
        "tags": ["goad", "corp"]
    })

    # Hop 3: Use dumped Administrator credentials to move to Domain Controller (CORP-DC-01)
    attack_ts += timedelta(seconds=90)
    records.append({
        "@timestamp": attack_ts.isoformat(),
        "winlog": {
            "event_id": 4624,
            "computer_name": "CORP-DC-01",
            "channel": "Security",
            "event_data": {
                "SubjectUserName": "adm_compromised",
                "TargetUserName": "administrator",
                "LogonType": "3",  # Network logon (lateral movement)
                "WorkstationName": "WKSTN-005",
                "LogonId": "0x6b2e2"
            },
            "user": {"name": "administrator", "domain": "CORP"}
        },
        "host": {"name": "CORP-DC-01", "ip": ["10.0.1.10"]},
        "event": {"code": "4624", "category": ["authentication"]},
        "tags": ["goad", "corp"]
    })

    # Hop 4: PsExec Remote command execution to install malicious service on DC
    attack_ts += timedelta(seconds=30)
    records.append({
        "@timestamp": attack_ts.isoformat(),
        "winlog": {
            "event_id": 4697,
            "computer_name": "CORP-DC-01",
            "channel": "Security",
            "event_data": {
                "SubjectUserName": "administrator",
                "ServiceName": "PSEXECSVC",
                "ServiceType": "0x10",
                "ServiceStartType": "2",
                "ServiceAccount": "LocalSystem",
                "ImagePath": "%SystemRoot%\\PSEXECSVC.exe"
            },
            "user": {"name": "administrator", "domain": "CORP"}
        },
        "host": {"name": "CORP-DC-01", "ip": ["10.0.1.10"]},
        "event": {"code": "4697", "category": ["service"]},
        "tags": ["goad", "corp"]
    })

    # Hop 5: Compromise database from CORP-DC-01
    attack_ts += timedelta(seconds=120)
    records.append({
        "@timestamp": attack_ts.isoformat(),
        "winlog": {
            "event_id": 4624,
            "computer_name": "CORP-SQL-PROD-01",
            "channel": "Security",
            "event_data": {
                "SubjectUserName": "administrator",
                "TargetUserName": "svc_sql",
                "LogonType": "3",
                "WorkstationName": "CORP-DC-01",
                "LogonId": "0x7c3f3"
            },
            "user": {"name": "svc_sql", "domain": "CORP"}
        },
        "host": {"name": "CORP-SQL-PROD-01", "ip": ["10.0.1.12"]},
        "event": {"code": "4624", "category": ["authentication"]},
        "tags": ["goad", "corp"]
    })

    # Chronologically sort all records so the log file simulates real-time arrivals
    records.sort(key=lambda x: x["@timestamp"])

    with open(OUT_FILE, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)

    print(f"[GhostRoute Generator] Successfully generated {len(records)} events.")
    print(f"  Target File: {OUT_FILE} ({OUT_FILE.stat().st_size / 1024:.2f} KB)")
    print("  Attack Chain:")
    print("    1. attacker-pc -> WKSTN-005 (RDP Logon as adm_compromised)")
    print("    2. WKSTN-005 (Mimikatz execution)")
    print("    3. WKSTN-005 -> CORP-DC-01 (Network logon as administrator)")
    print("    4. CORP-DC-01 (PSEXEC service install)")
    print("    5. CORP-DC-01 -> CORP-SQL-PROD-01 (logon as svc_sql)")


if __name__ == "__main__":
    main()
