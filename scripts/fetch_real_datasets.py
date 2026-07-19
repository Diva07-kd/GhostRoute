"""
fetch_real_datasets.py — Downloads real security datasets for Mordor and EVTX, and generates realistic GOAD datasets.
"""

from __future__ import annotations

import io
import json
import urllib.request
import zipfile
from pathlib import Path
from datetime import datetime, UTC, timedelta
import random

DATASETS_DIR = Path(__file__).parent.parent / "datasets"
USERS = [
    "jon.snow",
    "cersei.lannister",
    "tywin.lannister",
    "daenerys.targaryen",
    "arya.stark",
    "U6@DOM1",
    "U20@DOM1",
]
COMPUTERS = [
    "DC01.sevenkingdoms.local",
    "WINTERFELL.sevenkingdoms.local",
    "MEEREEN.essos.local",
    "DC02.north.sevenkingdoms.local",
    "CASTLEROCK.sevenkingdoms.local",
]
PROCESSES = [
    "cmd.exe",
    "powershell.exe",
    "psexec.exe",
    "wmiexec.py",
    "lsass.exe",
    "net.exe",
    "mimikatz.exe",
]


def download_file(url: str, output_path: Path) -> None:
    print(f"Downloading {url} ...")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    )
    with urllib.request.urlopen(req) as response:
        output_path.write_bytes(response.read())
    print(f"Saved to {output_path}")


def download_and_unzip_mordor(url: str, output_dir: Path) -> None:
    print(f"Downloading Mordor zip from {url} ...")
    output_dir.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    )
    with urllib.request.urlopen(req) as response:
        zip_data = response.read()
    
    with zipfile.ZipFile(io.BytesIO(zip_data)) as z:
        for name in z.namelist():
            if name.endswith(".json"):
                # Extract and save
                extracted_data = z.read(name)
                # Save to output_dir / "mordor_real.json"
                out_path = output_dir / "mordor_real.json"
                out_path.write_bytes(extracted_data)
                print(f"Extracted {name} -> {out_path} ({len(extracted_data):,} bytes)")


def generate_goad_dataset(output_path: Path, n: int = 1000) -> None:
    print(f"Generating realistic GOAD dataset with {n:,} records ...")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    start = datetime(2024, 2, 20, 9, 0, 0, tzinfo=UTC)
    records = []
    GOAD_EVENT_IDS = [4624, 4625, 4688, 4768, 4769, 1, 3]
    DOMAINS = ["SEVENKINGDOMS", "NORTH", "ESSOS"]
    
    for i in range(n):
        event_id = random.choice(GOAD_EVENT_IDS)
        ts = (start + timedelta(seconds=i * random.randint(10, 60))).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        computer = random.choice(COMPUTERS)
        src_user = random.choice(USERS).split("@")[0]
        domain = random.choice(DOMAINS)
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
            dst_computer = random.choice([c for c in COMPUTERS if c != computer])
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
        
    output_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    print(f"Successfully generated GOAD dataset to {output_path}")


def main() -> None:
    # 1. Download Mordor Real Dataset
    mordor_url = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/cmd_psexec_lsa_secrets_dump.zip"
    download_and_unzip_mordor(mordor_url, DATASETS_DIR / "mordor")
    
    # 2. Download EVTX sample
    evtx_url = "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/Lateral%20Movement/LM_impacket_docmexec_mmc_sysmon_01.evtx"
    download_file(evtx_url, DATASETS_DIR / "evtx" / "LM_impacket_docmexec_mmc_sysmon_01.evtx")
    
    # 3. Generate GOAD dataset
    generate_goad_dataset(DATASETS_DIR / "goad" / "goad_real.json", n=1000)


if __name__ == "__main__":
    main()
