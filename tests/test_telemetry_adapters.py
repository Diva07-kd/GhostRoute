"""
GhostRoute — Telemetry Adapters Unit and Integration Tests
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from ghostroute.adapters.windows_telemetry_adapter import WindowsTelemetryAdapter
from ghostroute.adapters.linux_telemetry_adapter import LinuxTelemetryAdapter
from ghostroute.adapters.network_telemetry_adapter import NetworkTelemetryAdapter
from ghostroute.adapters.cloud_telemetry_adapter import CloudTelemetryAdapter
from ghostroute.adapters.container_telemetry_adapter import ContainerTelemetryAdapter
from ghostroute.adapters.dataset_adapter import DatasetAdapter
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from ghostroute.cli import app


def test_windows_telemetry_adapter(tmp_path: Path):
    sample_file = tmp_path / "windows_sample.jsonl"
    record = {
        "Event": {
            "System": {
                "EventID": 1,
                "EventRecordID": 9999,
                "TimeCreated": {"#attributes": {"SystemTime": "2026-07-25T05:00:00.000Z"}},
                "Computer": "DESKTOP-GHOST"
            },
            "EventData": {
                "SubjectUserName": "Administrator",
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "cmd.exe /c whoami"
            }
        }
    }
    sample_file.write_text(json.dumps(record), encoding="utf-8")
    
    adapter = WindowsTelemetryAdapter()
    events = list(adapter.parse(sample_file))
    assert len(events) == 1
    event = events[0]
    assert event.event_type == EventType.process_create
    assert event.src_entity == "Administrator"
    assert event.dst_entity == "DESKTOP-GHOST"
    assert "cmd.exe" in event.process_name
    assert event.command_line == "cmd.exe /c whoami"


def test_linux_telemetry_adapter(tmp_path: Path):
    sample_file = tmp_path / "linux_sample.log"
    # Write one OSQuery, one Auditd, and one Syslog line
    lines = [
        json.dumps({
            "name": "pack_process_events",
            "columns": {
                "path": "/usr/bin/sudo",
                "cmdline": "sudo -i",
                "uid": "1000"
            },
            "calendarTime": "2026-07-25T05:00:00Z"
        }),
        "type=SYSCALL msg=audit(1785000000.123:99): arch=c000003e syscall=59 success=yes exit=0 auid=1000 exe=\"/usr/bin/id\"",
        "Jul 25 05:00:00 linux-srv sshd[1234]: Accepted publickey for admin from 192.168.1.50"
    ]
    sample_file.write_text("\n".join(lines), encoding="utf-8")
    
    adapter = LinuxTelemetryAdapter()
    events = list(adapter.parse(sample_file))
    assert len(events) == 3
    
    # OSQuery event
    assert events[0].source_type == "osquery"
    assert events[0].event_type == EventType.process_create
    
    # Auditd event
    assert events[1].source_type == "auditd"
    assert events[1].event_type == EventType.process_create
    
    # Syslog event
    assert events[2].source_type == "syslog"
    assert events[2].event_type == EventType.logon


def test_network_telemetry_adapter(tmp_path: Path):
    sample_file = tmp_path / "network_sample.jsonl"
    record = {
        "event_type": "dns",
        "timestamp": "2026-07-25T05:00:00.000Z",
        "src_ip": "192.168.1.100",
        "dest_ip": "8.8.8.8",
        "dns": {"rrname": "malicious.domain", "rrtype": "A"}
    }
    sample_file.write_text(json.dumps(record), encoding="utf-8")
    
    adapter = NetworkTelemetryAdapter()
    events = list(adapter.parse(sample_file))
    assert len(events) == 1
    assert events[0].event_type == EventType.network_connection
    assert events[0].src_entity == "192.168.1.100"
    assert events[0].dst_entity == "8.8.8.8"
    assert "malicious.domain" in events[0].command_line


def test_cloud_telemetry_adapter(tmp_path: Path):
    sample_file = tmp_path / "cloud_sample.jsonl"
    record = {
        "eventVersion": "1.08",
        "userIdentity": {"arn": "arn:aws:iam::123456789:user/admin"},
        "eventTime": "2026-07-25T05:00:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateUser",
        "sourceIPAddress": "203.0.113.50"
    }
    sample_file.write_text(json.dumps(record), encoding="utf-8")
    
    adapter = CloudTelemetryAdapter()
    events = list(adapter.parse(sample_file))
    assert len(events) == 1
    assert events[0].source_type == "aws_cloudtrail"
    assert events[0].src_entity == "arn:aws:iam::123456789:user/admin"
    assert events[0].dst_entity == "203.0.113.50"
    assert "CreateUser" in events[0].command_line


def test_container_telemetry_adapter(tmp_path: Path):
    sample_file = tmp_path / "container_sample.jsonl"
    record = {
        "verb": "create",
        "requestURI": "/api/v1/namespaces/default/pods",
        "stageTimestamp": "2026-07-25T05:00:00Z",
        "user": {"username": "admin"},
        "sourceIPs": ["192.168.1.200"],
        "objectRef": {"resource": "pods", "name": "nginx-deployment"}
    }
    sample_file.write_text(json.dumps(record), encoding="utf-8")
    
    adapter = ContainerTelemetryAdapter()
    events = list(adapter.parse(sample_file))
    assert len(events) == 1
    assert events[0].source_type == "k8s_audit"
    assert events[0].src_entity == "admin"
    assert events[0].dst_entity == "192.168.1.200"


def test_dataset_adapter(tmp_path: Path):
    sample_file = tmp_path / "dataset_sample.jsonl"
    # Caldera log
    record = {
        "host": "SOC-DC",
        "command": "whoami",
        "timestamp": "2026-07-25T05:00:00Z",
        "ability": {"name": "Whoami Discovery", "technique_id": "T1033"}
    }
    sample_file.write_text(json.dumps(record), encoding="utf-8")
    
    adapter = DatasetAdapter()
    events = list(adapter.parse(sample_file))
    assert len(events) == 1
    assert events[0].source_type == "caldera"
    assert events[0].src_entity == "SOC-DC"
    assert events[0].command_line == "whoami"
    assert events[0].technique_label == "T1033"


def test_telemetry_cli_commands():
    runner = CliRunner()
    
    # Test telemetry providers list command
    res = runner.invoke(app, ["telemetry", "providers"])
    assert res.exit_code == 0
    assert "Registered Telemetry Providers" in res.stdout
    assert "windows" in res.stdout
    assert "linux" in res.stdout

    # Test telemetry datasets list command
    res = runner.invoke(app, ["telemetry", "datasets"])
    assert res.exit_code == 0
    assert "Supported Research Datasets" in res.stdout
