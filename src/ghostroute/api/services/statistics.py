"""
GhostRoute API — Statistics Service
=====================================
Aggregates all raw JSONL data into structured summary payloads.
Results are cached by the DataCache to avoid repeated computation.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any

from ghostroute.api.services.loader import DataLoader


def compute_dashboard_stats(loader: DataLoader) -> dict[str, Any]:
    """Compute the full DashboardStats payload from loaded data."""
    evidence = loader.evidence_list
    paths = loader.paths_list
    nodes = loader.graph_nodes
    edges = loader.graph_edges

    # --- Risk distribution ---
    risk_counter: Counter[str] = Counter()
    risk_scores: list[float] = []
    for pkt in evidence:
        risk_counter[pkt.get("risk_tier", "medium")] += 1
        risk_scores.append(pkt.get("risk_score", 0.0))

    mean_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 0.0

    # --- Path scores ---
    path_scores = [p.get("path_score", 0.0) for p in paths]
    mean_path_score = sum(path_scores) / len(path_scores) if path_scores else 0.0

    # --- Hop counts ---
    hop_counts = [len(p.get("hops", [])) for p in paths]
    mean_hops = sum(hop_counts) / len(hop_counts) if hop_counts else 0.0

    # --- Technique frequency (from evidence) ---
    tech_counter: Counter[str] = Counter()
    tech_info: dict[str, dict[str, str]] = {}
    for pkt in evidence:
        for tech in pkt.get("attack_techniques_observed", []):
            tid = tech.get("technique_id", "")
            if tid:
                tech_counter[tid] += 1
                if tid not in tech_info:
                    tech_info[tid] = {
                        "name": tech.get("name", tid),
                        "tactic": tech.get("tactic", ""),
                    }
    top_techniques = [
        {
            "technique_id": tid,
            "name": tech_info[tid]["name"],
            "tactic": tech_info[tid]["tactic"],
            "count": count,
        }
        for tid, count in tech_counter.most_common(10)
    ]

    # --- Entity fanout (from graph nodes + edges) ---
    out_degree: Counter[str] = Counter()
    in_degree: Counter[str] = Counter()
    for edge in edges:
        src = edge.get("source", "")
        tgt = edge.get("target", "")
        if src:
            out_degree[src] += 1
        if tgt:
            in_degree[tgt] += 1

    node_meta: dict[str, dict[str, Any]] = {n["id"]: n for n in nodes}
    top_entities = sorted(
        [
            {
                "entity": node["id"],
                "node_type": node.get("node_type", "unknown"),
                "outgoing_edges": out_degree[node["id"]],
                "in_degree": in_degree[node["id"]],
                "first_seen": node.get("first_seen", ""),
                "last_seen": node.get("last_seen", ""),
            }
            for node in nodes
        ],
        key=lambda x: x["outgoing_edges"],
        reverse=True,
    )[:10]

    # --- Agreement breakdown (across all hops in all evidence) ---
    agreement_counter: Counter[str] = Counter()
    shap_failures = 0
    for pkt in evidence:
        for hop in pkt.get("hops", []):
            agreement_counter[hop.get("ml_agreement", "anomaly_only")] += 1
            if hop.get("shap_top_features") is None:
                shap_failures += 1

    # --- Timeline bins (hourly from detections) ---
    hour_events: Counter[str] = defaultdict(int)
    hour_flagged: Counter[str] = defaultdict(int)
    for det in loader.detections_list:
        ts = det.get("timestamp", "")
        if ts and len(ts) >= 13:
            hour_key = ts[:13]  # "2024-02-20T09"
            hour_events[hour_key] += 1
            if det.get("is_flagged", False):
                hour_flagged[hour_key] += 1

    timeline_bins = [
        {"hour": h, "event_count": hour_events[h], "flagged_count": hour_flagged[h]}
        for h in sorted(hour_events.keys())
    ]

    # --- Flagged edges ---
    flagged_edges = sum(1 for e in edges if e.get("is_flagged", False))

    return {
        "total_evidence_packets": len(evidence),
        "total_attack_paths": len(paths),
        "total_events": loader.total_events,
        "total_entities": len(nodes),
        "total_graph_edges": len(edges),
        "risk_distribution": {
            "low": risk_counter.get("low", 0),
            "medium": risk_counter.get("medium", 0),
            "high": risk_counter.get("high", 0),
            "critical": risk_counter.get("critical", 0),
            "total": len(evidence),
        },
        "mean_risk_score": round(mean_risk, 4),
        "mean_path_score": round(mean_path_score, 4),
        "mean_hops": round(mean_hops, 2),
        "top_techniques": top_techniques,
        "top_entities_by_fanout": top_entities,
        "agreement_breakdown": {
            "agrees": agreement_counter.get("agrees", 0),
            "disagrees": agreement_counter.get("disagrees", 0),
            "rule_only": agreement_counter.get("rule_only", 0),
            "anomaly_only": agreement_counter.get("anomaly_only", 0),
        },
        "timeline_bins": timeline_bins,
        "shap_failures": shap_failures,
        "distinct_techniques": len(tech_counter),
    }


def compute_metrics(loader: DataLoader) -> dict[str, Any]:
    """Compute the MetricsResponse payload."""
    # --- Anomaly score histogram ---
    raw_scores = [
        det["anomaly_score"]["raw_score"]
        for det in loader.detections_list
        if det.get("anomaly_score") and det["anomaly_score"].get("raw_score") is not None
    ]
    anomaly_hist = _make_histogram(raw_scores, bins=20)

    # --- Risk score histogram ---
    risk_scores = [pkt.get("risk_score", 0.0) for pkt in loader.evidence_list]
    risk_hist = _make_histogram(risk_scores, bins=20)

    # --- Top rule matches ---
    rule_counter: Counter[str] = Counter()
    for det in loader.detections_list:
        for rm in det.get("rule_matches", []):
            rule_counter[rm.get("rule_id", "")] += 1

    top_rules = []
    for rid, count in rule_counter.most_common(15):
        meta = loader.rule_index.get(rid, {"rule_title": rid, "technique": ""})
        top_rules.append(
            {
                "rule_id": rid,
                "rule_title": meta["rule_title"],
                "technique": meta["technique"],
                "count": count,
            }
        )

    # --- Detection timeline ---
    hour_events: Counter[str] = Counter()
    hour_flagged: Counter[str] = Counter()
    for det in loader.detections_list:
        ts = det.get("timestamp", "")
        if ts and len(ts) >= 13:
            hk = ts[:13]
            hour_events[hk] += 1
            if det.get("is_flagged", False):
                hour_flagged[hk] += 1

    timeline = [
        {"hour": h, "event_count": hour_events[h], "flagged_count": hour_flagged[h]}
        for h in sorted(hour_events.keys())
    ]

    # --- Technique heatmap (entity × technique → count) ---
    entity_tech: Counter[tuple[str, str]] = Counter()
    for pkt in loader.evidence_list:
        entry = pkt.get("entry_point", "")
        for tech in pkt.get("attack_techniques_observed", []):
            tid = tech.get("technique_id", "")
            if entry and tid:
                entity_tech[(entry, tid)] += 1

    heatmap = [
        {"entity": e, "technique": t, "count": c}
        for (e, t), c in entity_tech.most_common(50)
    ]

    return {
        "anomaly_score_histogram": anomaly_hist,
        "risk_score_histogram": risk_hist,
        "top_rule_matches": top_rules,
        "detection_timeline": timeline,
        "technique_heatmap": heatmap,
    }


def _make_histogram(values: list[float], bins: int = 20) -> list[dict[str, Any]]:
    if not values:
        return []
    mn, mx = min(values), max(values)
    if mn == mx:
        return [{"bin_start": mn, "bin_end": mx, "count": len(values)}]
    width = (mx - mn) / bins
    counts = [0] * bins
    for v in values:
        idx = min(int((v - mn) / width), bins - 1)
        counts[idx] += 1
    return [
        {
            "bin_start": round(mn + i * width, 4),
            "bin_end": round(mn + (i + 1) * width, 4),
            "count": counts[i],
        }
        for i in range(bins)
    ]
