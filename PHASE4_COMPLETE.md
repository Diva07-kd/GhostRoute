# GhostRoute — Phase 4 Completion Report (Graph Engine Layer)

## Executive Summary

Phase 4 of **GhostRoute** (Graph Engine Layer) has been fully implemented, tested, and verified.

The Graph Engine transforms streams of normalized `CanonicalEvent` records and optional Phase 3 `DetectionResult` records into directed entity-interaction multi-graphs (`networkx.MultiDiGraph`). The graph engine satisfies all structural and temporal query requirements to prepare GhostRoute for Phase 5 (Path Reconstruction & Attack Chain Analysis).

---

## Architecture & System Design

```
   [CanonicalEvent JSONL Stream]  +  [DetectionResult JSONL Stream (Optional)]
                                 │
                                 ▼
                     [ghostroute build-graph]
                                 │
                   ┌─────────────┴─────────────┐
                   ▼                           ▼
        [Node Creation & Typing]      [Edge Construction]
         - Account vs Host Infer       - MultiDiGraph (keyed by event_id)
         - first_seen / last_seen      - Joined Detection Scores/Labels
                                 │
                                 ▼
                    [JSON Node-Link Persistence]
                   - output/benchmark_graph.json
```

---

## Architectural Constraints & Implementation Summary

### Constraint 1: `MultiDiGraph` Keyed by `event_id`
* **Implementation**: Built using `nx.MultiDiGraph` in [`src/ghostroute/graph/build.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/build.py). Every edge is explicitly keyed by `event.event_id` (`graph.add_edge(src, dst, key=event.event_id, **attrs)`).
* **Verification**: `test_multi_edge_not_overwritten` in [`tests/test_graph_build.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_build.py) verifies that multiple events between identical node pairs create distinct edges preserving individual timestamps and command lines.

### Constraint 2: Ingest All Canonical Events with Optional Detection Annotations
* **Implementation**: The graph is constructed from *every* `CanonicalEvent`. If `DetectionResult` streams are provided, detection attributes (`is_flagged`, `rule_match_ids`, `anomaly_score`, `predicted_technique`) are joined by `event_id` as edge attributes. If detection results are missing, defaults (`is_flagged=False`, `rule_match_ids=[]`, `anomaly_score=None`, `predicted_technique=None`) are applied gracefully.
* **Local Events Decision**: Events with `dst_entity = None` (e.g. local process creation) create/update the `src_entity` node but do not create self-loop edges.
* **Per-Source Separation**: `build_graph` operates on a single source dataset at a time.
* **Verification**: `test_unflagged_events_still_create_edges` verifies that unflagged canonical events are preserved as graph edges.

### Constraint 3: Temporal Edge Queries
* **Implementation**: Implemented `get_outgoing_edges_sorted`, `get_incoming_edges_sorted`, and `get_edges_in_time_window` in [`src/ghostroute/graph/query.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/query.py). Outgoing and incoming edge lists are strictly ordered by `timestamp` ascending.
* **Verification**: `test_outgoing_edges_returned_in_temporal_order_regardless_of_insertion_order` in [`tests/test_graph_query.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_query.py) verifies that events inserted out of chronological order are returned strictly sorted.

### Constraint 4: Node Type Inference & Structural Stats
* **Implementation**: Implemented `infer_node_type` in [`src/ghostroute/graph/node_typing.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/node_typing.py) and structural stats (`graph_summary`, `top_n_by_fanout`) in [`src/ghostroute/graph/stats.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/stats.py).
* **Cross-Phase Fanout Verification**: `test_fanout_consistency_with_phase2_feature_engineering` in [`tests/test_graph_stats.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_stats.py) demonstrates that Phase 4 graph fanout ($\text{fanout}=3$) is $\ge$ Phase 2 causal max fanout ($\text{fanout}=2$), proving cross-phase logical agreement.

### Constraint 5: JSON Node-Link Persistence
* **Implementation**: Implemented `save_graph` and `load_graph` in [`src/ghostroute/graph/persistence.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/persistence.py) using `nx.node_link_data` / `nx.node_link_graph`.
* **Verification**: `test_persistence_round_trip_preserves_all_attributes` in [`tests/test_graph_persistence.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_persistence.py) verifies full structural and attribute dictionary equality after round-trip save/load.

### CLI Subcommand (`ghostroute build-graph`)
Added `ghostroute build-graph` subcommand to [`src/ghostroute/cli.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/cli.py).
Executed E2E verification:
```bash
ghostroute build-graph -c datasets/benchmark/labeled_canonical.jsonl -o output/benchmark_graph.json
```
Output:
- Nodes: 21 entity nodes
- Edges: 250 event edges
- Output JSON: `output/benchmark_graph.json`

---

## Test Suite Verification

Full test suite passed cleanly across **256 unit and integration tests**:
```bash
uv run pytest
```
- **256 passed**, 1 skipped (optional EVTX binary test).

---

## File Manifest (Phase 4 Additions)

- [`src/ghostroute/graph/__init__.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/__init__.py)
- [`src/ghostroute/graph/build.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/build.py)
- [`src/ghostroute/graph/node_typing.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/node_typing.py)
- [`src/ghostroute/graph/query.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/query.py)
- [`src/ghostroute/graph/stats.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/stats.py)
- [`src/ghostroute/graph/persistence.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/graph/persistence.py)
- [`src/ghostroute/cli.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/src/ghostroute/cli.py) (`build-graph` subcommand)
- [`tests/test_graph_build.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_build.py)
- [`tests/test_graph_query.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_query.py)
- [`tests/test_graph_stats.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_stats.py)
- [`tests/test_graph_persistence.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_graph_persistence.py)
- [`tests/test_node_typing.py`](file:///c:/Users/kdiva/OneDrive/Desktop/GhostRoute/tests/test_node_typing.py)

---

## Next Steps

Phase 4 is complete. GhostRoute is ready for **Phase 5 (Reconstruction Engine)**:
1. **Time-Respecting Path Traversal**: Walking temporal sequences of anomalous/flagged edges out of compromise entry points.
2. **Multi-Hop Attack Chain Discovery**: Chaining entity hops into unified lateral movement paths for SOC analyst review.
