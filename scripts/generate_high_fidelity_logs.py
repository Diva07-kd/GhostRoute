"""
GhostRoute — High-Fidelity Network Security Logs Generator
==========================================================
Generates realistic mock Suricata alerts (eve.json) and Zeek connection logs (conn.json)
to simulate live threat hunting telemetry inside the GhostRoute enterprise datasets.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import structlog

log = structlog.get_logger("generate_high_fidelity_logs")


def generate_all() -> None:
    base_dir = Path("datasets")
    base_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(UTC)

    # 1. Generate Suricata Alerts (eve.json)
    suricata_dir = base_dir / "suricata"
    suricata_dir.mkdir(parents=True, exist_ok=True)
    suricata_events = []

    for i in range(100):
        ts = (now - timedelta(minutes=100 - i)).isoformat()
        src_ip = "192.168.1.100" if i % 10 == 0 else f"10.0.0.{10 + (i % 20)}"
        dst_ip = "192.168.1.5" if i % 10 == 0 else "10.0.0.1"

        alert_msg = "ET EXPLOIT Double Pulsar" if i % 10 == 0 else "ET POLICY Http Request to suspicious domain"
        sig_id = 2024000 + i

        event = {
            "timestamp": ts,
            "flow_id": 100000 + i,
            "in_iface": "eth0",
            "event_type": "alert",
            "src_ip": src_ip,
            "src_port": 49152 + i,
            "dest_ip": dst_ip,
            "dest_port": 445 if i % 10 == 0 else 80,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": sig_id,
                "rev": 1,
                "signature": alert_msg,
                "category": "Attempted Administrator Privilege Gain",
                "severity": 1 if i % 10 == 0 else 3
            }
        }
        suricata_events.append(json.dumps(event))

    eve_path = suricata_dir / "eve.json"
    eve_path.write_text("\n".join(suricata_events))
    log.info("suricata_eve_generated", path=str(eve_path), count=len(suricata_events))

    # 2. Generate Zeek Connection Logs (conn.json)
    zeek_dir = base_dir / "zeek"
    zeek_dir.mkdir(parents=True, exist_ok=True)
    zeek_events = []

    for i in range(150):
        ts = (now - timedelta(minutes=150 - i)).isoformat()
        src = f"172.16.5.{10 + (i % 5)}"
        dst = "172.16.5.1"
        event = {
            "ts": ts,
            "uid": f"Cxyz{i}",
            "id.orig_h": src,
            "id.orig_p": 5000 + i,
            "id.resp_h": dst,
            "id.resp_p": 80,
            "proto": "tcp",
            "service": "http",
            "duration": 0.5 + (i * 0.1),
            "orig_bytes": 100 + (i * 10),
            "resp_bytes": 200 + (i * 20),
            "conn_state": "SF",
            "history": "ShADadfF"
        }
        zeek_events.append(json.dumps(event))

    conn_path = zeek_dir / "conn.json"
    conn_path.write_text("\n".join(zeek_events))
    log.info("zeek_conn_generated", path=str(conn_path), count=len(zeek_events))


if __name__ == "__main__":
    generate_all()
