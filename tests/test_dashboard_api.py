"""
test_dashboard_api.py
=====================
Integration tests for the dashboard REST endpoints.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ghostroute.api.server import create_app


def _write_fixtures(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.jsonl"
    evidence.write_text(json.dumps({
        "path_id": "p1",
        "hops": [
            {"event_id": "e1", "src_entity": "HOST-A", "dst_entity": "user.x",
             "timestamp": "2024-02-20T09:00:00Z", "rule_match_ids": ["r1"],
             "rule_derived_technique": "T1558.003", "ml_predicted_technique": "T1003.001",
             "anomaly_score": -0.65, "ml_agreement": "disagrees", "shap_top_features": None},
            {"event_id": "e2", "src_entity": "user.x", "dst_entity": "DC01",
             "timestamp": "2024-02-20T10:00:00Z", "rule_match_ids": [],
             "rule_derived_technique": None, "ml_predicted_technique": "T1003.001",
             "anomaly_score": -0.71, "ml_agreement": "anomaly_only", "shap_top_features": None},
        ],
        "attack_techniques_observed": [
            {"technique_id": "T1003.001", "name": "LSASS Memory", "tactic": "Credential Access"},
            {"technique_id": "T1558.003", "name": "Kerberoasting", "tactic": "Credential Access"},
        ],
        "risk_score": 39.0, "risk_tier": "medium",
        "narrative": "Test narrative text.",
        "entry_point": "HOST-A", "terminal_point": "DC01", "time_span_seconds": 3600.0,
    }) + "\n")

    detections = tmp_path / "detections.jsonl"
    detections.write_text(json.dumps({
        "event_id": "e1", "timestamp": "2024-02-20T09:00:00Z",
        "src_entity": "HOST-A", "dst_entity": "user.x",
        "rule_matches": [{"rule_id": "r1", "rule_title": "Kerberoasting",
                          "attack_technique": "T1558.003", "event_id": "e1"}],
        "anomaly_score": {"event_id": "e1", "raw_score": -0.65, "is_anomalous": True},
        "technique_prediction": None, "is_flagged": True,
    }) + "\n")

    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps({
        "directed": True, "multigraph": True, "graph": {},
        "nodes": [
            {"id": "HOST-A", "node_type": "host",
             "first_seen": "2024-02-20T09:00:00+00:00", "last_seen": "2024-02-20T10:00:00+00:00"},
            {"id": "user.x", "node_type": "unknown",
             "first_seen": "2024-02-20T09:00:00+00:00", "last_seen": "2024-02-20T10:00:00+00:00"},
            {"id": "DC01", "node_type": "host",
             "first_seen": "2024-02-20T10:00:00+00:00", "last_seen": "2024-02-20T10:00:00+00:00"},
        ],
        "links": [
            {"source": "HOST-A", "target": "user.x", "event_id": "e1",
             "timestamp": "2024-02-20T09:00:00Z", "is_flagged": True,
             "ml_agreement": "disagrees", "anomaly_score": -0.65,
             "rule_derived_technique": "T1558.003"},
        ],
    }))

    paths_f = tmp_path / "paths.jsonl"
    paths_f.write_text(json.dumps({
        "path_id": "p1",
        "hops": [
            {"src_entity": "HOST-A", "dst_entity": "user.x",
             "timestamp": "2024-02-20T09:00:00Z"},
            {"src_entity": "user.x", "dst_entity": "DC01",
             "timestamp": "2024-02-20T10:00:00Z"},
        ],
        "path_score": 0.95,
    }) + "\n")

    canonical = tmp_path / "canonical.jsonl"
    canonical.write_text('{"event_id": "e1"}\n')

    os.environ["GHOSTROUTE_EVIDENCE_PATH"] = str(evidence)
    os.environ["GHOSTROUTE_DETECTIONS_PATH"] = str(detections)
    os.environ["GHOSTROUTE_GRAPH_PATH"] = str(graph)
    os.environ["GHOSTROUTE_ATTACK_PATHS_PATH"] = str(paths_f)
    os.environ["GHOSTROUTE_CANONICAL_PATH"] = str(canonical)


@pytest.fixture()
def client(tmp_path):
    _write_fixtures(tmp_path)
    import ghostroute.api.config as cfg_mod
    cfg_mod._settings = None
    app = create_app()
    with TestClient(app) as c:
        yield c


# ── /dashboard ────────────────────────────────────────────────────────────────


def test_dashboard_returns_200(client):
    assert client.get("/dashboard").status_code == 200


def test_dashboard_total_evidence(client):
    data = client.get("/dashboard").json()
    assert data["total_evidence_packets"] == 1


def test_dashboard_risk_distribution(client):
    data = client.get("/dashboard").json()
    assert data["risk_distribution"]["medium"] == 1
    assert data["risk_distribution"]["total"] == 1


def test_dashboard_top_techniques_present(client):
    data = client.get("/dashboard").json()
    ids = [t["technique_id"] for t in data["top_techniques"]]
    assert "T1003.001" in ids


def test_dashboard_agreement_breakdown(client):
    data = client.get("/dashboard").json()
    ag = data["agreement_breakdown"]
    assert ag["disagrees"] >= 1 or ag["anomaly_only"] >= 1


# ── /datasets ─────────────────────────────────────────────────────────────────


def test_datasets_returns_list(client):
    data = client.get("/datasets").json()
    assert isinstance(data, list)
    assert len(data) == 5


def test_datasets_all_exist(client):
    data = client.get("/datasets").json()
    for ds in data:
        assert ds["exists"] is True


# ── /evidence ─────────────────────────────────────────────────────────────────


def test_evidence_list_returns_200(client):
    assert client.get("/evidence").status_code == 200


def test_evidence_total(client):
    data = client.get("/evidence").json()
    assert data["total"] == 1


def test_evidence_items_have_correct_fields(client):
    data = client.get("/evidence").json()
    item = data["items"][0]
    assert item["path_id"] == "p1"
    assert item["risk_tier"] == "medium"
    assert item["hop_count"] == 2


def test_evidence_filter_by_risk_tier(client):
    data = client.get("/evidence?risk_tier=critical").json()
    assert data["total"] == 0


def test_evidence_detail_returns_full_packet(client):
    resp = client.get("/evidence/p1")
    assert resp.status_code == 200
    data = resp.json()
    assert data["path_id"] == "p1"
    assert len(data["hops"]) == 2
    assert "narrative" in data


def test_evidence_detail_404_for_unknown(client):
    assert client.get("/evidence/nonexistent_id").status_code == 404


# ── /graph ────────────────────────────────────────────────────────────────────


def test_graph_returns_200(client):
    assert client.get("/graph").status_code == 200


def test_graph_node_count(client):
    data = client.get("/graph").json()
    assert data["node_count"] == 3


def test_graph_edge_count(client):
    data = client.get("/graph").json()
    assert data["edge_count"] == 1


def test_graph_flagged_edges(client):
    data = client.get("/graph").json()
    assert data["flagged_edge_count"] == 1


# ── /paths ────────────────────────────────────────────────────────────────────


def test_paths_returns_200(client):
    assert client.get("/paths").status_code == 200


def test_paths_total(client):
    data = client.get("/paths").json()
    assert data["total"] == 1


def test_paths_item_fields(client):
    data = client.get("/paths").json()
    item = data["items"][0]
    assert item["path_id"] == "p1"
    assert item["path_score"] == pytest.approx(0.95)
    assert item["hop_count"] == 2


# ── /upload ───────────────────────────────────────────────────────────────────


def test_upload_raw_logs_endpoint(client):
    # Load actual sample_goad.json fixture file
    fixture_path = Path(__file__).parent / "fixtures" / "sample_goad.json"
    if not fixture_path.exists():
        # Fallback to relative path if run from diff Cwd
        fixture_path = Path("tests") / "fixtures" / "sample_goad.json"

    file_bytes = fixture_path.read_bytes()
    resp = client.post(
        "/upload",
        data={"source_type": "goad"},
        files={"file": ("sample_goad.json", file_bytes, "application/json")},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert "packets_count" in data
    # Verify it cleared the cache and we can still call /dashboard
    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200


def test_upload_evtx_autodetect(client):
    # Verify we can upload raw evtx and it autodetects the source type even if form has "goad"
    fixture_path = Path("datasets/evtx/LM_impacket_docmexec_mmc_sysmon_01.evtx")
    if not fixture_path.exists():
        fixture_path = Path("..") / "datasets" / "evtx" / "LM_impacket_docmexec_mmc_sysmon_01.evtx"

    if fixture_path.exists():
        file_bytes = fixture_path.read_bytes()
        resp = client.post(
            "/upload",
            data={"source_type": "goad"},  # form says goad, but filename says evtx
            files={"file": ("LM_impacket_docmexec_mmc_sysmon_01.evtx", file_bytes, "application/octet-stream")},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"


def test_upload_validation_error(client):
    # Verify a non-json file uploaded with source_type=goad returns 400 Bad Request
    resp = client.post(
        "/upload",
        data={"source_type": "goad"},
        files={"file": ("malformed.txt", b"plain text content here which is not json", "text/plain")},
    )
    assert resp.status_code == 400
    data = resp.json()
    assert "detail" in data
    assert "No valid events could be parsed" in data["detail"]


