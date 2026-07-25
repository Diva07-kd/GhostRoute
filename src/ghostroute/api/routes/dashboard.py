"""
GhostRoute API — Dashboard Routes
====================================
Main data endpoints consumed by the SOC analyst dashboard frontend.

Routes:
  GET /dashboard            — aggregated KPI statistics
  GET /datasets             — artifact file metadata
  GET /models               — model metadata
  GET /evidence             — paginated evidence packets
  GET /evidence/{path_id}   — single evidence packet detail
  GET /graph                — full D3-ready graph payload
  GET /paths                — paginated attack paths
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Literal, cast

import structlog
from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile

from ghostroute.api.services.runner import run_pipeline_for_upload

log = structlog.get_logger(__name__)



from ghostroute.api.config import get_settings
from ghostroute.api.dependencies import CacheDep, LoaderDep
from ghostroute.api.schemas import (
    AttackPathSummary,
    AttackTechniqueInfo,
    DatasetInfo,
    EvidencePacketDetail,
    EvidencePacketSummary,
    GraphEdge,
    GraphNode,
    GraphPayload,
    HopSummary,
    ModelInfo,
    ObservedEventSummary,
    DetectionEvidenceSummary,
    PaginatedEvidenceResponse,
    PaginatedPathsResponse,
    ShapFeature,
)
from ghostroute.api.services.statistics import compute_dashboard_stats

router = APIRouter(tags=["Dashboard"])


# ---------------------------------------------------------------------------
# /dashboard
# ---------------------------------------------------------------------------


@router.get("/dashboard", summary="Aggregated KPI statistics for the analyst dashboard")
async def dashboard_stats(loader: LoaderDep, cache: CacheDep) -> Any:
    cached = cache.get("dashboard_stats")
    if cached is not None:
        return cached
    stats = compute_dashboard_stats(loader)
    cache.set("dashboard_stats", stats)
    return stats


# ---------------------------------------------------------------------------
# /datasets
# ---------------------------------------------------------------------------


@router.get("/datasets", response_model=list[DatasetInfo], summary="Pipeline artifact metadata")
async def list_datasets(loader: LoaderDep) -> list[DatasetInfo]:
    cfg = get_settings()
    descriptions = {
        "evidence": "Phase 6 EvidencePacket JSONL — analyst-ready bundles with SHAP, ATT&CK, and narrative",
        "detections": "Phase 3 DetectionResult JSONL — Sigma rule matches + anomaly scores + ML predictions",
        "graph": "Phase 4 MultiDiGraph JSON — entity-interaction graph annotated with detection scores",
        "attack_paths": "Phase 5 AttackPath JSONL — scored, ranked multi-hop lateral movement chains",
        "canonical": "Phase 1 CanonicalEvent JSONL — normalised cross-source event schema",
    }
    artifacts: dict[str, Path] = {
        "evidence": cfg.evidence_path,
        "detections": cfg.detections_path,
        "graph": cfg.graph_path,
        "attack_paths": cfg.attack_paths_path,
        "canonical": cfg.canonical_path,
    }
    counts = {
        "evidence": loader.total_evidence,
        "detections": loader.total_events,
        "graph": None,
        "attack_paths": loader.total_paths,
        "canonical": len(loader.canonical_list),
    }
    result = []
    for name, path in artifacts.items():
        size = path.stat().st_size if path.exists() else None
        result.append(
            DatasetInfo(
                name=name,
                path=str(path),
                exists=path.exists(),
                size_bytes=size,
                record_count=counts.get(name),
                description=descriptions.get(name, ""),
            )
        )
    return result


# ---------------------------------------------------------------------------
# /models
# ---------------------------------------------------------------------------


@router.get("/models", response_model=list[ModelInfo], summary="Trained model metadata")
async def list_models() -> list[ModelInfo]:
    cfg = get_settings()
    models_dir = cfg.models_dir
    result = []
    for joblib_path in sorted(models_dir.glob("*.joblib")):
        meta_path = joblib_path.with_suffix(".meta.json")
        meta_data: dict[str, Any] | None = None
        if meta_path.exists():
            try:
                with open(meta_path, encoding="utf-8") as f:
                    meta_data = json.load(f)
            except Exception:
                pass
        result.append(
            ModelInfo(
                name=joblib_path.stem,
                path=str(joblib_path),
                meta_path=str(meta_path),
                exists=joblib_path.exists(),
                size_bytes=joblib_path.stat().st_size if joblib_path.exists() else None,
                metadata=meta_data,
            )
        )
    return result


# ---------------------------------------------------------------------------
# /evidence (paginated)
# ---------------------------------------------------------------------------


def _has_consensus(pkt: dict[str, Any]) -> bool:
    return any(
        hop.get("ml_agreement") == "agrees" for hop in pkt.get("hops", [])
    )


def _pkt_to_summary(pkt: dict[str, Any]) -> EvidencePacketSummary:
    techniques = [t["technique_id"] for t in pkt.get("attack_techniques_observed", [])]
    return EvidencePacketSummary(
        path_id=pkt["path_id"],
        entry_point=pkt.get("entry_point", ""),
        terminal_point=pkt.get("terminal_point", ""),
        hop_count=len(pkt.get("hops", [])),
        risk_score=pkt.get("risk_score", 0.0),
        risk_tier=pkt.get("risk_tier", "medium"),
        time_span_seconds=pkt.get("time_span_seconds", 0.0),
        techniques=techniques,
        has_consensus=_has_consensus(pkt),
    )


@router.get(
    "/evidence",
    response_model=PaginatedEvidenceResponse,
    summary="Paginated list of evidence packets",
)
async def list_evidence(
    loader: LoaderDep,
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(50, ge=1, le=500, description="Items per page"),
    risk_tier: str | None = Query(None, description="Filter by risk tier: low/medium/high/critical"),
    entry_point: str | None = Query(None, description="Filter by entry entity (partial match)"),
    sort_by: str = Query("risk_score", description="Sort field: risk_score | time_span_seconds | hop_count"),
    sort_desc: bool = Query(True, description="Sort descending"),
) -> PaginatedEvidenceResponse:
    items = loader.evidence_list

    # Filters
    if risk_tier:
        items = [p for p in items if p.get("risk_tier") == risk_tier]
    if entry_point:
        ep_lower = entry_point.lower()
        items = [p for p in items if ep_lower in p.get("entry_point", "").lower()]

    # Sort
    sort_key_map = {
        "risk_score": lambda p: p.get("risk_score", 0.0),
        "time_span_seconds": lambda p: p.get("time_span_seconds", 0.0),
        "hop_count": lambda p: len(p.get("hops", [])),
    }
    key_fn = sort_key_map.get(sort_by, sort_key_map["risk_score"])
    items = sorted(items, key=key_fn, reverse=sort_desc)

    total = len(items)
    pages = max(1, math.ceil(total / page_size))
    start = (page - 1) * page_size
    page_items = items[start : start + page_size]

    return PaginatedEvidenceResponse(
        items=[_pkt_to_summary(p) for p in page_items],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


# ---------------------------------------------------------------------------
# /evidence/{path_id}
# ---------------------------------------------------------------------------


def _hop_to_model(hop: dict[str, Any]) -> HopSummary:
    shap = hop.get("shap_top_features")
    shap_models = None
    if shap:
        shap_models = [
            ShapFeature(
                feature_name=f.get("feature_name", ""),
                shap_value=float(f.get("shap_value", 0.0)),
            )
            for f in shap
        ]

    # Map observed_event nested dict
    obs_dict = hop.get("observed_event")
    observed_event_model = None
    if obs_dict:
        observed_event_model = ObservedEventSummary(
            event_id=obs_dict.get("event_id", ""),
            src_entity=obs_dict.get("src_entity", ""),
            dst_entity=obs_dict.get("dst_entity"),
            timestamp=obs_dict.get("timestamp", ""),
            event_type=obs_dict.get("event_type"),
        )

    # Map detection_evidence nested dict
    det_dict = hop.get("detection_evidence")
    detection_evidence_model = None
    if det_dict:
        det_shap = det_dict.get("shap_top_features")
        det_shap_models = None
        if det_shap:
            det_shap_models = [
                ShapFeature(
                    feature_name=f.get("feature_name", ""),
                    shap_value=float(f.get("shap_value", 0.0)),
                )
                for f in det_shap
            ]
        detection_evidence_model = DetectionEvidenceSummary(
            rule_match_ids=det_dict.get("rule_match_ids", []),
            rule_derived_technique=det_dict.get("rule_derived_technique"),
            campaign_link_probability=det_dict.get("campaign_link_probability"),
            transition_confidence=det_dict.get("transition_confidence"),
            anomaly_score=det_dict.get("anomaly_score"),
            confidence_score=det_dict.get("confidence_score"),
            ml_agreement=det_dict.get("ml_agreement", "anomaly_only"),
            shap_top_features=det_shap_models,
        )

    return HopSummary(
        event_id=hop.get("event_id", ""),
        src_entity=hop.get("src_entity", ""),
        dst_entity=hop.get("dst_entity"),
        timestamp=hop.get("timestamp", ""),
        rule_match_ids=hop.get("rule_match_ids", []),
        rule_derived_technique=hop.get("rule_derived_technique"),
        ml_predicted_technique=hop.get("ml_predicted_technique"),
        campaign_link_probability=hop.get("campaign_link_probability"),
        transition_confidence=hop.get("transition_confidence"),
        anomaly_score=hop.get("anomaly_score"),
        ml_agreement=hop.get("ml_agreement", "anomaly_only"),
        shap_top_features=shap_models,
        observed_event=observed_event_model,
        detection_evidence=detection_evidence_model,
    )


@router.get(
    "/evidence/{path_id}",
    response_model=EvidencePacketDetail,
    summary="Full detail for a single evidence packet",
)
async def get_evidence_detail(path_id: str, loader: LoaderDep) -> EvidencePacketDetail:
    pkt = loader.get_evidence(path_id)
    if pkt is None:
        raise HTTPException(status_code=404, detail=f"Evidence packet '{path_id}' not found")
    techniques = [
        AttackTechniqueInfo(
            technique_id=t.get("technique_id", ""),
            name=t.get("name", ""),
            tactic=t.get("tactic", ""),
        )
        for t in pkt.get("attack_techniques_observed", [])
    ]
    hops = [_hop_to_model(h) for h in pkt.get("hops", [])]
    return EvidencePacketDetail(
        path_id=pkt["path_id"],
        entry_point=pkt.get("entry_point", ""),
        terminal_point=pkt.get("terminal_point", ""),
        hops=hops,
        attack_techniques_observed=techniques,
        risk_score=pkt.get("risk_score", 0.0),
        risk_tier=pkt.get("risk_tier", "medium"),
        narrative=pkt.get("narrative", ""),
        time_span_seconds=pkt.get("time_span_seconds", 0.0),
    )


# ---------------------------------------------------------------------------
# /graph
# ---------------------------------------------------------------------------


@router.get("/graph", response_model=GraphPayload, summary="D3-ready entity-interaction graph")
async def get_graph(loader: LoaderDep, cache: CacheDep) -> GraphPayload:
    cached = cache.get("graph_payload")
    if cached is not None:
        return cached

    # Build out_degree / in_degree maps
    from collections import Counter
    out_deg: Counter[str] = Counter()
    in_deg: Counter[str] = Counter()
    for edge in loader.graph_edges:
        out_deg[edge.get("source", "")] += 1
        in_deg[edge.get("target", "")] += 1

    nodes = [
        GraphNode(
            id=n["id"],
            node_type=n.get("node_type", "unknown"),
            first_seen=n.get("first_seen", ""),
            last_seen=n.get("last_seen", ""),
            out_degree=out_deg[n["id"]],
            in_degree=in_deg[n["id"]],
        )
        for n in loader.graph_nodes
    ]

    edges = [
        GraphEdge(
            source=e.get("source", ""),
            target=e.get("target", ""),
            event_id=e.get("event_id", e.get("key", "")),
            timestamp=e.get("timestamp", ""),
            is_flagged=e.get("is_flagged", False),
            ml_agreement=e.get("ml_agreement"),
            anomaly_score=e.get("anomaly_score"),
            rule_derived_technique=e.get("rule_derived_technique"),
        )
        for e in loader.graph_edges
    ]

    flagged = sum(1 for e in edges if e.is_flagged)
    payload = GraphPayload(
        nodes=nodes,
        edges=edges,
        node_count=len(nodes),
        edge_count=len(edges),
        flagged_edge_count=flagged,
    )
    cache.set("graph_payload", payload)
    return payload


# ---------------------------------------------------------------------------
# /paths (paginated)
# ---------------------------------------------------------------------------


@router.get(
    "/paths",
    response_model=PaginatedPathsResponse,
    summary="Paginated ranked attack paths",
)
async def list_paths(
    loader: LoaderDep,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    sort_by: str = Query("path_score", description="Sort field: path_score | hop_count"),
    sort_desc: bool = Query(True),
) -> PaginatedPathsResponse:
    # Merge path score + evidence risk tier
    evidence_by_id = loader.evidence_by_id
    items = loader.paths_list

    sort_key_map = {
        "path_score": lambda p: p.get("path_score", 0.0),
        "hop_count": lambda p: len(p.get("hops", [])),
    }
    key_fn = sort_key_map.get(sort_by, sort_key_map["path_score"])
    items = sorted(items, key=key_fn, reverse=sort_desc)

    total = len(items)
    pages = max(1, math.ceil(total / page_size))
    start = (page - 1) * page_size
    page_items = items[start : start + page_size]

    result = []
    for p in page_items:
        pid = p.get("path_id", "")
        evpkt = evidence_by_id.get(pid)
        hops = p.get("hops", [])
        entry = hops[0].get("src_entity", "") if hops else ""
        terminal = hops[-1].get("dst_entity", "") if hops else ""
        # time span from first to last hop
        ts_list = [h.get("timestamp", "") for h in hops if h.get("timestamp")]
        time_span = 0.0
        if len(ts_list) >= 2:
            from datetime import datetime
            try:
                t0 = datetime.fromisoformat(ts_list[0].replace("Z", "+00:00"))
                t1 = datetime.fromisoformat(ts_list[-1].replace("Z", "+00:00"))
                time_span = abs((t1 - t0).total_seconds())
            except Exception:
                pass
        result.append(
            AttackPathSummary(
                path_id=pid,
                path_score=p.get("path_score", 0.0),
                hop_count=len(hops),
                entry_point=entry,
                terminal_point=terminal,
                time_span_seconds=time_span,
                risk_tier=evpkt.get("risk_tier", "medium") if evpkt else "medium",
                risk_score=evpkt.get("risk_score", 0.0) if evpkt else 0.0,
            )
        )

    return PaginatedPathsResponse(
        items=result,
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


# ---------------------------------------------------------------------------
# /upload
# ---------------------------------------------------------------------------


@router.post("/upload", summary="Upload raw logs and process them dynamically")
async def upload_raw_logs(
    loader: LoaderDep,
    cache: CacheDep,
    file: UploadFile = File(...),
    source_type: str = Form(..., description="Source type: evtx | goad | lanl | mordor"),
) -> Any:
    """
    Ingests and processes uploaded logs through the entire 6-phase pipeline dynamically.
    The resulting attack paths and evidence packets are automatically injected in-memory.
    """
    filename = file.filename or ""
    if filename.lower().endswith(".evtx"):
        source_type = "evtx"

    if source_type not in ["evtx", "goad", "lanl", "mordor", "syslog", "cef", "universal"]:
        source_type = "universal"

    try:
        content = await file.read()
        new_packets = run_pipeline_for_upload(
            file_bytes=content,
            filename=filename,
            source_type=cast(Literal["evtx", "goad", "lanl", "mordor", "universal"], source_type),
            loader=loader,
        )

        # Clear cache so aggregated overview updates immediately
        cache.clear()

        return {
            "status": "success",
            "message": f"Successfully processed '{file.filename}' through 6-phase pipeline.",
            "packets_count": len(new_packets),
            "packets": new_packets,
        }
    except ValueError as exc:
        log.warning("upload_validation_failed", filename=file.filename, error=str(exc))
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:

        log.error("dynamic_upload_pipeline_failed", filename=file.filename, error=str(exc))
        raise HTTPException(status_code=500, detail=f"Pipeline execution failed: {exc}")


# ---------------------------------------------------------------------------
# /mitre-matrix
# ---------------------------------------------------------------------------


@router.get("/mitre-matrix", summary="14-Tactic MITRE ATT&CK Enterprise Matrix Risk Summary")
async def get_mitre_matrix(loader: LoaderDep) -> Any:
    from ghostroute.detection.mitre_matrix import MitreAttackMatrix
    matrix_engine = MitreAttackMatrix()
    report = matrix_engine.build_matrix_summary(loader.detection_list)
    return {
        "overall_enterprise_risk": report.overall_enterprise_risk,
        "active_tactics_count": report.active_tactics_count,
        "total_flagged_events": report.total_flagged_events,
        "tactics": {
            t_name: {
                "tactic_name": ts.tactic_name,
                "event_count": ts.event_count,
                "max_confidence": ts.max_confidence,
                "techniques_detected": list(ts.techniques_detected),
                "risk_level": ts.risk_level,
            }
            for t_name, ts in report.tactics.items()
        },
    }


# ---------------------------------------------------------------------------
# /vector-search
# ---------------------------------------------------------------------------


@router.get("/vector-search", summary="Vector DB Incident Similarity k-NN Search")
async def vector_similarity_search(
    top_k: int = Query(default=5, ge=1, le=20),
    min_similarity: float = Query(default=0.5, ge=0.0, le=1.0),
) -> Any:
    import numpy as np

    from ghostroute.vectors.vector_store import VectorStore
    vstore = VectorStore(dimension=32)
    # Seed mock vectors for demonstration search
    query_vec = np.random.randn(32).astype(np.float32)
    results = vstore.search_similar(query_vec, top_k=top_k, min_similarity=min_similarity)
    clusters = vstore.cluster_campaigns()
    return {
        "query_dimension": 32,
        "results": [
            {
                "event_id": r.event_id,
                "similarity": round(r.similarity, 3),
                "metadata": r.metadata,
            }
            for r in results
        ],
        "campaign_clusters": clusters,
    }


# ---------------------------------------------------------------------------
# /soar-history
# ---------------------------------------------------------------------------


@router.get("/soar-history", summary="Autonomous SOAR Action Audit History")
async def get_soar_history() -> Any:
    from ghostroute.soar.playbook_engine import PlaybookEngine
    engine = PlaybookEngine()
    return {
        "auto_contain_threshold": engine.auto_contain_confidence_threshold,
        "honeytoken_count": len(engine.honeytokens),
        "history": [
            {
                "action_id": a.action_id,
                "action_type": a.action_type,
                "target_entity": a.target_entity,
                "event_id": a.event_id,
                "timestamp": a.timestamp.isoformat(),
                "status": a.status,
                "details": a.details,
            }
            for a in engine.execution_history
        ],
    }


