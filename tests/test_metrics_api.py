"""
test_metrics_api.py
===================
Tests the GET /metrics endpoint — histograms, timelines, heatmaps.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ghostroute.api.server import create_app


def _write_fixtures(tmp_path: Path) -> None:
    records = []
    det_records = []
    for i in range(5):
        records.append({
            "path_id": f"p{i}",
            "hops": [{"event_id": f"e{i}", "src_entity": f"HOST-{i}", "dst_entity": "DC01",
                      "timestamp": f"2024-02-20T{9+i:02d}:00:00Z", "rule_match_ids": [f"r{i}"],
                      "rule_derived_technique": "T1558.003", "ml_predicted_technique": "T1003.001",
                      "anomaly_score": -0.6 - i * 0.01, "ml_agreement": "disagrees",
                      "shap_top_features": None}],
            "attack_techniques_observed": [
                {"technique_id": "T1003.001", "name": "LSASS Memory", "tactic": "Credential Access"}
            ],
            "risk_score": 35.0 + i, "risk_tier": "medium",
            "narrative": f"Narrative {i}",
            "entry_point": f"HOST-{i}", "terminal_point": "DC01",
            "time_span_seconds": float(i * 600),
        })
        det_records.append({
            "event_id": f"e{i}",
            "timestamp": f"2024-02-20T{9+i:02d}:00:00Z",
            "src_entity": f"HOST-{i}", "dst_entity": "DC01",
            "rule_matches": [{"rule_id": f"r{i}", "rule_title": f"Rule {i}",
                              "attack_technique": "T1558.003", "event_id": f"e{i}"}],
            "anomaly_score": {"event_id": f"e{i}", "raw_score": -0.6 - i * 0.01, "is_anomalous": True},
            "technique_prediction": None, "is_flagged": True,
        })

    ev = tmp_path / "evidence.jsonl"
    ev.write_text("\n".join(json.dumps(r) for r in records) + "\n")

    det = tmp_path / "detections.jsonl"
    det.write_text("\n".join(json.dumps(r) for r in det_records) + "\n")

    g = tmp_path / "graph.json"
    g.write_text(json.dumps({"directed": True, "multigraph": True, "graph": {}, "nodes": [], "links": []}))

    pa = tmp_path / "paths.jsonl"
    pa.write_text("")

    ca = tmp_path / "canonical.jsonl"
    ca.write_text("")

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


def test_metrics_returns_200(client):
    assert client.get("/metrics").status_code == 200


def test_metrics_has_anomaly_histogram(client):
    data = client.get("/metrics").json()
    assert "anomaly_score_histogram" in data
    assert isinstance(data["anomaly_score_histogram"], list)
    assert len(data["anomaly_score_histogram"]) > 0


def test_metrics_anomaly_histogram_structure(client):
    data = client.get("/metrics").json()
    b = data["anomaly_score_histogram"][0]
    assert "bin_start" in b and "bin_end" in b and "count" in b
    assert b["count"] >= 0


def test_metrics_has_risk_histogram(client):
    data = client.get("/metrics").json()
    assert "risk_score_histogram" in data
    assert len(data["risk_score_histogram"]) > 0


def test_metrics_has_detection_timeline(client):
    data = client.get("/metrics").json()
    assert "detection_timeline" in data
    assert len(data["detection_timeline"]) == 5  # 5 distinct hours


def test_metrics_timeline_structure(client):
    data = client.get("/metrics").json()
    b = data["detection_timeline"][0]
    assert "hour" in b and "event_count" in b and "flagged_count" in b


def test_metrics_has_top_rule_matches(client):
    data = client.get("/metrics").json()
    assert "top_rule_matches" in data
    assert len(data["top_rule_matches"]) == 5


def test_metrics_rule_structure(client):
    data = client.get("/metrics").json()
    r = data["top_rule_matches"][0]
    assert "rule_id" in r and "rule_title" in r and "technique" in r and "count" in r


def test_metrics_has_technique_heatmap(client):
    data = client.get("/metrics").json()
    assert "technique_heatmap" in data


def test_metrics_heatmap_structure(client):
    data = client.get("/metrics").json()
    assert len(data["technique_heatmap"]) > 0
    row = data["technique_heatmap"][0]
    assert "entity" in row and "technique" in row and "count" in row
