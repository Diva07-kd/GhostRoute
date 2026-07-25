"""
GhostRoute — Core Graph Construction
=====================================
Constructs a directed entity-interaction MultiDiGraph from CanonicalEvents
and enriches it via the Evidence Annotation Layer.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import TYPE_CHECKING

import networkx as nx
import structlog

from ghostroute.graph.node_typing import infer_node_type

if TYPE_CHECKING:
    from ghostroute.detection.schema import DetectionResult
    from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)


def build_graph(
    canonical_events: Iterator[CanonicalEvent] | Iterable[CanonicalEvent],
    detection_results: Iterator[DetectionResult] | Iterable[DetectionResult] | None = None,
) -> nx.MultiDiGraph:
    """
    Graph Construction Layer:
    Build a directed MultiDiGraph from canonical events.
    To maintain backward compatibility, optional detection results can be passed in.

    Parameters
    ----------
    canonical_events: Stream of CanonicalEvent records.
    detection_results: Stream of DetectionResult records (optional, for backward compatibility).

    Returns
    -------
    nx.MultiDiGraph containing all nodes and edges (benign or malicious).
    """
    graph = nx.MultiDiGraph()
    raw_events = list(canonical_events)
    from ghostroute.correlation.correlation_engine import CorrelationEngine
    events_list = CorrelationEngine().correlate(raw_events)
    log.info("graph_build_started", event_count=len(raw_events), session_count=len(events_list))

    for event in events_list:
        ts_iso = event.timestamp.isoformat()
        source = event.source_type

        # 1. Update / Create src_entity Node preserving entity metadata
        src = event.src_entity
        node_t_src = infer_node_type(src, source)
        if not graph.has_node(src):
            graph.add_node(
                src,
                node_type=node_t_src,
                hostname=src if node_t_src == "host" else None,
                IP=src if ("." in src and not src.endswith("$")) else None,
                user=src if node_t_src == "account" else None,
                first_seen=ts_iso,
                last_seen=ts_iso,
                event_types=[str(event.event_type.value)],
            )
        else:
            n_data = graph.nodes[src]
            n_data["first_seen"] = min(n_data["first_seen"], ts_iso)
            n_data["last_seen"] = max(n_data["last_seen"], ts_iso)
            if "event_types" not in n_data:
                n_data["event_types"] = [str(event.event_type.value)]
            elif str(event.event_type.value) not in n_data["event_types"]:
                n_data["event_types"].append(str(event.event_type.value))

        # 2. Skip edge creation for dst_entity=None, but preserve node.
        dst = event.dst_entity
        if dst is None:
            continue

        # 3. Update / Create dst_entity Node preserving entity metadata
        node_t_dst = infer_node_type(dst, source)
        if not graph.has_node(dst):
            graph.add_node(
                dst,
                node_type=node_t_dst,
                hostname=dst if node_t_dst == "host" else None,
                IP=dst if ("." in dst and not dst.endswith("$")) else None,
                user=dst if node_t_dst == "account" else None,
                first_seen=ts_iso,
                last_seen=ts_iso,
                event_types=[str(event.event_type.value)],
            )
        else:
            n_data = graph.nodes[dst]
            n_data["first_seen"] = min(n_data["first_seen"], ts_iso)
            n_data["last_seen"] = max(n_data["last_seen"], ts_iso)
            if "event_types" not in n_data:
                n_data["event_types"] = [str(event.event_type.value)]
            elif str(event.event_type.value) not in n_data["event_types"]:
                n_data["event_types"].append(str(event.event_type.value))

        # 4. Add edge keyed by event_id to MultiDiGraph (initially unannotated)
        edge_attrs = {
            "event_id": event.event_id,
            "raw_event_id": event.raw_event_id,
            "timestamp": ts_iso,
            "event_type": str(event.event_type.value),
            "source_type": event.source_type,
            "logon_id": event.logon_id,
            "process_name": event.process_name,
            "parent_process": event.parent_process,
            "command_line": event.command_line,
            "technique_label": event.technique_label,
            # Initialize empty/benign evidence defaults
            "is_flagged": False,
            "rule_match_ids": [],
            "anomaly_score": None,
            "campaign_link_probability": None,
            "confidence_score": 0.0,
            "kill_chain_stage": None,
            "severity": None,
            "next_edge_links": {},
        }
        graph.add_edge(src, dst, key=event.event_id, **edge_attrs)

    log.info(
        "graph_build_completed",
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
    )

    # In case detection results are provided directly (backward compatibility), annotate now
    if detection_results is not None:
        annotate_graph(graph, detection_results)

    return graph


# ===========================================================================
# Evidence Annotation Layer
# ===========================================================================


def annotate_sigma(
    graph: nx.MultiDiGraph, detection_results: Iterable[DetectionResult]
) -> nx.MultiDiGraph:
    """Enrich graph components with Sigma rule matching telemetry."""
    det_map = {d.event_id: d for d in detection_results}
    for _u, _v, key, d in graph.edges(data=True, keys=True):
        det = det_map.get(key)
        if det is not None and det.rule_matches:
            d["rule_match_ids"] = [rm.rule_id for rm in det.rule_matches]
            d["severity"] = det.severity
    return graph


def annotate_anomaly(
    graph: nx.MultiDiGraph, detection_results: Iterable[DetectionResult]
) -> nx.MultiDiGraph:
    """Enrich graph components with unsupervised anomaly scores."""
    det_map = {d.event_id: d for d in detection_results}
    for _u, _v, key, d in graph.edges(data=True, keys=True):
        det = det_map.get(key)
        if det is not None and det.anomaly_score is not None:
            d["anomaly_score"] = det.anomaly_score.raw_score
    return graph


def annotate_confidence(
    graph: nx.MultiDiGraph, detection_results: Iterable[DetectionResult]
) -> nx.MultiDiGraph:
    """Enrich graph components with unified confidence scores and alert flags."""
    det_map = {d.event_id: d for d in detection_results}
    for _u, _v, key, d in graph.edges(data=True, keys=True):
        det = det_map.get(key)
        if det is not None:
            d["confidence_score"] = det.confidence_score
            d["is_flagged"] = det.is_flagged
            d["kill_chain_stage"] = det.kill_chain_stage
    return graph


def annotate_ccm(
    graph: nx.MultiDiGraph, detection_results: Iterable[DetectionResult] | None = None
) -> nx.MultiDiGraph:
    """
    Enrich graph transitions with Campaign Continuity Model (CCM) probabilities.
    Precomputes the campaign transition matrix offline over adjacent edges.
    """
    from pathlib import Path

    import joblib

    from ghostroute.detection.classifier.lightgbm_model import predict_with_shap
    from ghostroute.features.featurize import featurize_events
    from ghostroute.schema.canonical_event import CanonicalEvent, EventType

    lgb_model = None
    lgb_path = Path("models/lightgbm.joblib")
    if lgb_path.exists():
        try:
            lgb_model = joblib.load(lgb_path)
        except Exception:
            pass

    # 1. Reconstruct CanonicalEvent objects from the graph edge attributes
    events_list: list[CanonicalEvent] = []
    for u, v, k, d in graph.edges(keys=True, data=True):
        ts = datetime.fromisoformat(d["timestamp"].replace("Z", "+00:00"))
        event = CanonicalEvent(
            event_id=d["event_id"],
            raw_event_id=d.get("raw_event_id"),
            timestamp=ts,
            source_type=d["source_type"],
            src_entity=u,
            dst_entity=v,
            event_type=EventType(d["event_type"]),
            logon_id=d.get("logon_id"),
            process_name=d.get("process_name"),
            parent_process=d.get("parent_process"),
            command_line=d.get("command_line"),
            technique_label=d.get("technique_label"),
        )
        events_list.append(event)

    # 2. Extract feature vectors
    fvs = featurize_events(events_list)
    fv_map = {fv.event_id: fv for fv in fvs}

    # Initialize next_edge_links maps
    for _u, _v, _k, d in graph.edges(data=True, keys=True):
        d["next_edge_links"] = {}

    # Sort all edges chronologically
    edges_sorted = sorted(
        [(u, v, k, d) for u, v, k, d in graph.edges(data=True, keys=True)],
        key=lambda x: datetime.fromisoformat(x[3]["timestamp"].replace("Z", "+00:00"))
    )

    # Annotate flat campaign_link_probability if detection results are passed
    if detection_results is not None:
        det_map = {d.event_id: d for d in detection_results}
        for _u, _v, key, d in graph.edges(data=True, keys=True):
            det = det_map.get(key)
            if det is not None and det.campaign_link_probability is not None:
                d["campaign_link_probability"] = det.campaign_link_probability

    if lgb_model is None:
        return graph

    n_edges = len(edges_sorted)
    det_map_dict = {d.event_id: d for d in detection_results} if detection_results else {}

    # 3. Compute Campaign Continuity transition matrix (Transition matrix enrichment)
    for i in range(n_edges):
        u_A, v_A, k_A, d_A = edges_sorted[i]
        t_A = datetime.fromisoformat(d_A["timestamp"].replace("Z", "+00:00"))
        fv_A = fv_map.get(k_A)
        if not fv_A:
            continue

        for j in range(i + 1, n_edges):
            u_B, v_B, k_B, d_B = edges_sorted[j]
            t_B = datetime.fromisoformat(d_B["timestamp"].replace("Z", "+00:00"))
            gap = (t_B - t_A).total_seconds()
            if gap > 14400.0:  # 4-hour temporal gap boundary
                break

            # Topology connectivity check (shares user or host)
            shares_node = (u_A == u_B or u_A == v_B or v_A == u_B or v_A == v_B)
            if not shares_node:
                continue

            fv_B = fv_map.get(k_B)
            if not fv_B:
                continue

            det_B = det_map_dict.get(k_B)
            conf_B = float(det_B.confidence_score) if (det_B is not None and hasattr(det_B, "confidence_score")) else 0.5

            # Predict transition probability
            pred = predict_with_shap(lgb_model, fv_B, fv_A)
            prob = float(pred.predicted_probability)

            from ghostroute.reconstruction.schema import TransitionEdge
            t_edge = TransitionEdge(
                next_edge_id=k_B,
                campaign_link_probability=prob,
                transition_confidence=conf_B,
            )
            d_A["next_edge_links"][k_B] = t_edge.model_dump()

    return graph


def annotate_graph(
    graph: nx.MultiDiGraph, detection_results: Iterable[DetectionResult]
) -> nx.MultiDiGraph:
    """
    Main orchestrator for the Evidence Annotation Layer.
    Enriches graph nodes and edges with multi-source telemetry.
    """
    graph = annotate_sigma(graph, detection_results)
    graph = annotate_anomaly(graph, detection_results)
    graph = annotate_confidence(graph, detection_results)
    graph = annotate_ccm(graph, detection_results)
    return graph
