"""
GhostRoute — Core Graph Construction
=====================================
Constructs a directed entity-interaction MultiDiGraph from CanonicalEvents
and optional DetectionResults. Keyed strictly by event_id on nx.MultiDiGraph.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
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
    Build a directed MultiDiGraph from canonical events and optional detection results.

    Parameters
    ----------
    canonical_events: Stream of CanonicalEvent records.
    detection_results: Stream of DetectionResult records (optional).

    Returns
    -------
    nx.MultiDiGraph where:
      - Nodes represent entities (hosts or accounts).
      - Edges represent distinct events, keyed explicitly by event_id.
    """
    graph = nx.MultiDiGraph()

    # Index detection results by event_id if provided
    det_map: dict[str, DetectionResult] = {}
    if detection_results is not None:
        det_map = {det.event_id: det for det in detection_results}

    events_list = list(canonical_events)
    log.info("graph_build_started", event_count=len(events_list), det_count=len(det_map))

    for event in events_list:
        ts_iso = event.timestamp.isoformat()
        source = event.source_type

        # 1. Update / Create src_entity Node
        src = event.src_entity
        if not graph.has_node(src):
            graph.add_node(
                src,
                node_type=infer_node_type(src, source),
                first_seen=ts_iso,
                last_seen=ts_iso,
            )
        else:
            n_data = graph.nodes[src]
            n_data["first_seen"] = min(n_data["first_seen"], ts_iso)
            n_data["last_seen"] = max(n_data["last_seen"], ts_iso)

        # 2. Handle events with no destination (local events like local process_create)
        # EXPLICIT DESIGN CHOICE: Skip edge creation for dst_entity=None, but preserve node.
        dst = event.dst_entity
        if dst is None:
            continue

        # 3. Update / Create dst_entity Node
        if not graph.has_node(dst):
            graph.add_node(
                dst,
                node_type=infer_node_type(dst, source),
                first_seen=ts_iso,
                last_seen=ts_iso,
            )
        else:
            n_data = graph.nodes[dst]
            n_data["first_seen"] = min(n_data["first_seen"], ts_iso)
            n_data["last_seen"] = max(n_data["last_seen"], ts_iso)

        # 4. Extract joined detection annotations
        det = det_map.get(event.event_id)
        if det is not None:
            is_flagged = bool(det.is_flagged)
            rule_match_ids = [r.rule_id for r in det.rule_matches]
            anomaly_score = det.anomaly_score.raw_score if det.anomaly_score else None
            predicted_technique = (
                det.technique_prediction.predicted_class if det.technique_prediction else None
            )
        else:
            is_flagged = False
            rule_match_ids = []
            anomaly_score = None
            predicted_technique = None

        # 5. Add edge keyed by event_id to MultiDiGraph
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
            "is_flagged": is_flagged,
            "rule_match_ids": rule_match_ids,
            "anomaly_score": anomaly_score,
            "predicted_technique": predicted_technique,
        }

        graph.add_edge(src, dst, key=event.event_id, **edge_attrs)

    log.info(
        "graph_build_completed",
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
    )
    return graph
