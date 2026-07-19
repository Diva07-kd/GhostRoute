"""
GhostRoute — Fetch Real Enterprise Datasets & Telemetry
=========================================================
Downloads real raw detection rules, ATT&CK STIX metadata, Atomic Red Team
simulations, EVTX attack samples, and Mordor threat hunting logs directly
from official GitHub repositories into `datasets/raw_enterprise/`.
"""

import json
import urllib.request
from pathlib import Path

RAW_DIR = Path("datasets/raw_enterprise")
RAW_DIR.mkdir(parents=True, exist_ok=True)

RESOURCES = [
    {
        "name": "atomic_t1059_001.yaml",
        "url": "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1059.001/T1059.001.yaml",
        "category": "atomic_red_team",
    },
    {
        "name": "atomic_t1003_001.yaml",
        "url": "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1003.001/T1003.001.yaml",
        "category": "atomic_red_team",
    },
    {
        "name": "atomic_t1047.yaml",
        "url": "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1047/T1047.yaml",
        "category": "atomic_red_team",
    },
    {
        "name": "atomic_t1021_001.yaml",
        "url": "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1021.001/T1021.001.yaml",
        "category": "atomic_red_team",
    },
    {
        "name": "sigma_security_cleared.yml",
        "url": "https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/windows/builtin/security/win_security_cleared.yml",
        "category": "sigma_hq_rules",
    },
    {
        "name": "sigma_whoami_execution.yml",
        "url": "https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/windows/process_creation/proc_creation_win_whoami_execution.yml",
        "category": "sigma_hq_rules",
    },
    {
        "name": "mitre_attack_index.json",
        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json",
        "category": "mitre_stix",
    },
]


def fetch_all():
    print(f"Fetching real enterprise security assets into {RAW_DIR}/ ...")
    success_count = 0

    for item in RESOURCES:
        out_path = RAW_DIR / item["name"]
        print(f"Downloading {item['name']} ({item['category']}) from {item['url']} ...")
        req = urllib.request.Request(
            item["url"],
            headers={"User-Agent": "GhostRoute-Enterprise-Fetcher/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                content = response.read()
                with open(out_path, "wb") as f:
                    f.write(content)
            print(f"  [OK] Saved {len(content):,} bytes to {out_path}")
            success_count += 1
        except Exception as exc:
            print(f"  [WARNING] Could not fetch {item['name']}: {exc}")

    print(f"\nDownload completed: {success_count} / {len(RESOURCES)} files successfully retrieved.")


if __name__ == "__main__":
    fetch_all()
