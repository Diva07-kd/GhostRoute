"""
GhostRoute API — Pipeline Runner Service
==========================================
Executes the full 6-phase pipeline dynamically on user-uploaded logs in a
temporary directory, then updates the memory index.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Literal

import joblib
import structlog

from ghostroute.api.services.loader import DataLoader
from ghostroute.detection.engine import DetectionEngine
from ghostroute.detection.rules.rule_engine import RuleEngine
from ghostroute.evidence.build import build_evidence_packets
from ghostroute.features.feature_schema import FeatureVector
from ghostroute.features.featurize import _read_canonical_events, featurize_file
from ghostroute.graph.build import build_graph
from ghostroute.graph.persistence import save_graph
from ghostroute.pipeline.ingest import ingest_file
from ghostroute.reconstruction.reconstruct import reconstruct_attack_paths

log = structlog.get_logger(__name__)


def _read_feature_vectors(features_path: Path) -> list[FeatureVector]:
    fvs: list[FeatureVector] = []
    with open(features_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                fvs.append(FeatureVector.from_jsonl_line(line))
    return fvs


def run_pipeline_for_upload(
    file_bytes: bytes,
    filename: str,
    source_type: Literal["evtx", "goad", "lanl", "mordor", "universal"],
    loader: DataLoader,
    rules_dir: Path = Path("rules/sigma"),
    models_dir: Path = Path("models"),
) -> list[dict[str, Any]]:
    """
    Executes the entire 6-phase pipeline on uploaded raw bytes in a sandbox directory,
    indexes the resulting evidence packets, and returns them.
    """
    log.info("upload_pipeline_run_start", filename=filename, source_type=source_type)

    with tempfile.TemporaryDirectory(prefix="ghostroute_run_") as tmp_dir:
        tmp_path = Path(tmp_dir)

        # 0. Save raw uploaded bytes to disk
        raw_file = tmp_path / f"raw_{filename}"
        raw_file.write_bytes(file_bytes)

        # File paths for each phase
        canonical_path = tmp_path / "canonical.jsonl"
        features_path = tmp_path / "features.jsonl"
        detections_path = tmp_path / "detections.jsonl"
        graph_path = tmp_path / "graph.json"
        paths_path = tmp_path / "paths.jsonl"
        evidence_path = tmp_path / "evidence.jsonl"

        # --- Phase 1: Ingest ---
        summary = ingest_file(raw_file, source_type, canonical_path)
        if summary.records_converted == 0:
            raise ValueError(
                f"No valid events could be parsed from the uploaded file '{filename}'. "
                f"Please ensure the file format matches the selected source type '{source_type}'."
            )


        # --- Phase 2: Featurize ---
        featurize_file(canonical_path, features_path)

        # --- Phase 3: Detect ---
        re = RuleEngine()
        re.load_rules(rules_dir)


        # Model selection logic: prioritize v2 models, fallback to source-specific v1
        if source_type == "lanl":
            if_path = models_dir / "isolation_forest_lanl.joblib"
        elif source_type == "mordor":
            if_path = models_dir / "isolation_forest_mordor.joblib"
        elif source_type == "universal":
            if_path = models_dir / "isolation_forest_universal.pkl"
        else:
            if_path = models_dir / "isolation_forest_v2.joblib"
            if not if_path.exists():
                if_path = models_dir / "isolation_forest_lanl.joblib"

        if not if_path.exists():
            # final fallback to universal pkl
            if_path = models_dir / "isolation_forest_universal.pkl"

        if not if_path.exists():
            raise FileNotFoundError(f"Anomaly model not found: {if_path}")

        if_model = joblib.load(if_path)

        lgbm_path = models_dir / "lgbm_classifier.pkl"
        if not lgbm_path.exists():
            lgbm_path = models_dir / "lightgbm.joblib"

        lgbm_model = joblib.load(lgbm_path) if lgbm_path.exists() else None

        de = DetectionEngine(
            rule_engine=re,
            isolation_forest_models={source_type: if_model},
            lightgbm_model=lgbm_model,
        )

        events = _read_canonical_events(canonical_path)
        # Construct graph from all canonical events first (Graph Construction Layer)
        graph = build_graph(events)

        # Run detections (Evidence Annotation Layer)
        features = _read_feature_vectors(features_path)
        detections = list(de.run(events, features))
        with open(detections_path, "w", encoding="utf-8") as f:
            for d in detections:
                f.write(d.to_jsonl_line() + "\n")

        # Annotate graph with detection metrics
        from ghostroute.graph.build import annotate_graph
        graph = annotate_graph(graph, detections)
        save_graph(graph, graph_path)

        # --- Phase 5: Reconstruct ---
        # Note: default gap of 4 hours (14400s)
        paths = reconstruct_attack_paths(graph, max_gap_seconds=14400, min_hops=2)
        with open(paths_path, "w", encoding="utf-8") as f:
            for p in paths:
                f.write(p.model_dump_json() + "\n")

        # --- Phase 6: Evidence ---
        packets, _ = build_evidence_packets(paths_path, detections_path)
        with open(evidence_path, "w", encoding="utf-8") as f:
            for pkt in packets:
                f.write(pkt.model_dump_json() + "\n")

        # --- Read outputs to load in-memory ---
        evidence_dicts = []
        with open(evidence_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    evidence_dicts.append(json.loads(line))

        detection_dicts = []
        with open(detections_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    detection_dicts.append(json.loads(line))

        path_dicts = []
        with open(paths_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    path_dicts.append(json.loads(line))

        with open(graph_path, encoding="utf-8") as f:
            graph_json = json.load(f)

        # Retrieve nodes and links/edges
        nodes = graph_json.get("nodes", [])
        edges = graph_json.get("links") or graph_json.get("edges") or []

        # --- Phase 7: Inject dynamically into loader ---
        loader.load_dynamic_packets(
            packets=evidence_dicts,
            detections=detection_dicts,
            paths=path_dicts,
            graph_nodes=nodes,
            graph_edges=edges,
        )

        log.info(
            "upload_pipeline_run_complete",
            packets_count=len(evidence_dicts),
            new_events=len(detection_dicts),
            new_edges=len(edges),
        )

        return evidence_dicts
