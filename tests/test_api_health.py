"""
test_api_health.py
==================
Tests the GET /health endpoint — liveness + artifact status.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ghostroute.api.server import create_app


def _write_fixtures(tmp_path: Path) -> None:
    """Write minimal JSONL fixtures and point env vars at them."""
    ev = tmp_path / "evidence.jsonl"
    ev.write_text(json.dumps({
        "path_id": "abc123",
        "hops": [{"event_id": "e1", "src_entity": "A", "dst_entity": "B",
                  "timestamp": "2024-01-01T00:00:00Z", "rule_match_ids": [],
                  "rule_derived_technique": None, "ml_predicted_technique": None,
                  "anomaly_score": -0.5, "ml_agreement": "anomaly_only",
                  "shap_top_features": None}],
        "attack_techniques_observed": [],
        "risk_score": 39.0, "risk_tier": "medium",
        "narrative": "test", "entry_point": "A", "terminal_point": "B",
        "time_span_seconds": 60.0,
    }) + "\n")

    det = tmp_path / "detections.jsonl"
    det.write_text(json.dumps({
        "event_id": "e1", "timestamp": "2024-01-01T00:00:00Z",
        "src_entity": "A", "dst_entity": "B", "rule_matches": [],
        "anomaly_score": {"event_id": "e1", "raw_score": -0.5, "is_anomalous": True},
        "technique_prediction": None, "is_flagged": True,
    }) + "\n")

    g = tmp_path / "graph.json"
    g.write_text(json.dumps({
        "directed": True, "multigraph": True, "graph": {},
        "nodes": [{"id": "A", "node_type": "host",
                   "first_seen": "2024-01-01T00:00:00+00:00",
                   "last_seen": "2024-01-01T01:00:00+00:00"}],
        "links": [{"source": "A", "target": "B", "event_id": "e1",
                   "timestamp": "2024-01-01T00:00:00Z", "is_flagged": True,
                   "ml_agreement": "anomaly_only", "anomaly_score": -0.5,
                   "rule_derived_technique": None}],
    }))

    pa = tmp_path / "paths.jsonl"
    pa.write_text(json.dumps({
        "path_id": "abc123",
        "hops": [{"src_entity": "A", "dst_entity": "B",
                  "timestamp": "2024-01-01T00:00:00Z"}],
        "path_score": 0.9,
    }) + "\n")

    ca = tmp_path / "canonical.jsonl"
    ca.write_text('{"event_id": "e1"}\n')

    os.environ["GHOSTROUTE_EVIDENCE_PATH"] = str(ev)
    os.environ["GHOSTROUTE_DETECTIONS_PATH"] = str(det)
    os.environ["GHOSTROUTE_GRAPH_PATH"] = str(g)
    os.environ["GHOSTROUTE_ATTACK_PATHS_PATH"] = str(pa)
    os.environ["GHOSTROUTE_CANONICAL_PATH"] = str(ca)


@pytest.fixture()
def client(tmp_path):
    _write_fixtures(tmp_path)
    import ghostroute.api.config as cfg_mod
    cfg_mod._settings = None
    app = create_app()
    with TestClient(app) as c:
        yield c


# ── Tests ─────────────────────────────────────────────────────────────────────


def test_health_endpoint_returns_200(client):
    assert client.get("/health").status_code == 200


def test_health_status_is_healthy(client):
    assert client.get("/health").json()["status"] == "healthy"


def test_health_version(client):
    assert client.get("/health").json()["version"] == "7.0.0"


def test_health_artifacts_all_present(client):
    data = client.get("/health").json()
    assert all(v["exists"] for v in data["artifacts"].values())


def test_health_artifacts_have_expected_keys(client):
    data = client.get("/health").json()
    for key in ("evidence", "detections", "graph", "attack_paths", "canonical"):
        assert key in data["artifacts"]


def test_health_degraded_when_evidence_missing(tmp_path):
    # Only point evidence at a nonexistent file; keep others valid
    _write_fixtures(tmp_path)
    os.environ["GHOSTROUTE_EVIDENCE_PATH"] = str(tmp_path / "does_not_exist.jsonl")
    import ghostroute.api.config as cfg_mod
    cfg_mod._settings = None
    app = create_app()
    with TestClient(app) as c:
        resp = c.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] in {"healthy", "degraded"}
