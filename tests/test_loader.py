"""
test_loader.py
==============
Tests the DataLoader service — JSONL indexing and edge flattening.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ghostroute.api.services.loader import DataLoader


def _write_jsonl(path: Path, records: list) -> None:
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n")


@pytest.fixture()
def loader(tmp_path):
    evidence = tmp_path / "evidence.jsonl"
    _write_jsonl(evidence, [
        {"path_id": "p1", "hops": [{"event_id": "e1", "src_entity": "A", "dst_entity": "B",
            "timestamp": "2024-01-01T00:00:00Z", "rule_match_ids": [],
            "rule_derived_technique": None, "ml_predicted_technique": "T1003.001",
            "anomaly_score": -0.6, "ml_agreement": "anomaly_only", "shap_top_features": None}],
         "attack_techniques_observed": [{"technique_id": "T1003.001", "name": "LSASS", "tactic": "Cred"}],
         "risk_score": 38.5, "risk_tier": "medium",
         "narrative": "test", "entry_point": "A", "terminal_point": "B", "time_span_seconds": 100.0},
    ])
    detections = tmp_path / "detections.jsonl"
    _write_jsonl(detections, [
        {"event_id": "e1", "timestamp": "2024-01-01T00:00:00Z",
         "src_entity": "A", "dst_entity": "B",
         "rule_matches": [{"rule_id": "r1", "rule_title": "Test Rule", "attack_technique": "T1003.001", "event_id": "e1"}],
         "anomaly_score": {"event_id": "e1", "raw_score": -0.6, "is_anomalous": True},
         "technique_prediction": None, "is_flagged": True},
    ])
    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps({
        "directed": True, "multigraph": True, "graph": {},
        "nodes": [{"id": "A", "node_type": "host", "first_seen": "2024-01-01T00:00:00+00:00", "last_seen": "2024-01-01T01:00:00+00:00"}],
        "links": [{"source": "A", "target": "B", "event_id": "e1", "timestamp": "2024-01-01T00:00:00Z",
                   "is_flagged": True, "ml_agreement": "anomaly_only", "anomaly_score": -0.6, "rule_derived_technique": None}],
    }))
    paths = tmp_path / "paths.jsonl"
    _write_jsonl(paths, [{"path_id": "p1", "hops": [{"src_entity": "A", "dst_entity": "B", "timestamp": "2024-01-01T00:00:00Z"}], "path_score": 0.9}])
    canonical = tmp_path / "canonical.jsonl"
    _write_jsonl(canonical, [{"event_id": "e1"}])

    dl = DataLoader()
    dl.load(evidence, detections, graph, paths, canonical)
    return dl


def test_loader_is_loaded(loader):
    assert loader.is_loaded


def test_loader_evidence_count(loader):
    assert loader.total_evidence == 1


def test_loader_evidence_by_id(loader):
    pkt = loader.get_evidence("p1")
    assert pkt is not None
    assert pkt["risk_tier"] == "medium"


def test_loader_detections_count(loader):
    assert loader.total_events == 1


def test_loader_detection_by_event_id(loader):
    det = loader.get_detection("e1")
    assert det is not None
    assert det["is_flagged"] is True


def test_loader_paths_count(loader):
    assert loader.total_paths == 1


def test_loader_path_by_id(loader):
    p = loader.get_path("p1")
    assert p is not None
    assert p["path_score"] == pytest.approx(0.9)


def test_loader_graph_nodes(loader):
    assert loader.total_entities == 1
    assert loader.graph_nodes[0]["id"] == "A"


def test_loader_graph_edges(loader):
    assert loader.total_graph_edges == 1
    assert loader.graph_edges[0]["source"] == "A"


def test_loader_rule_index(loader):
    assert "r1" in loader.rule_index
    assert loader.rule_index["r1"]["rule_title"] == "Test Rule"


def test_loader_canonical_count(loader):
    assert len(loader.canonical_list) == 1
