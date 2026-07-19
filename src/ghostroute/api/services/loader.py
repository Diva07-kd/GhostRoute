"""
GhostRoute API — Data Loader Service
=====================================
Loads and indexes all Phase 1-6 JSONL/JSON artifacts into memory at startup.
Provides fast indexed lookups by path_id, event_id, entity name, etc.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class DataLoader:
    """
    Singleton-style data loader.  Call `load()` once on startup; thereafter
    all attributes are populated and ready for queries.
    """

    def __init__(self) -> None:
        self._loaded = False

        # Evidence packets: path_id → dict
        self.evidence_by_id: dict[str, dict[str, Any]] = {}
        self.evidence_list: list[dict[str, Any]] = []

        # Detection results: event_id → dict
        self.detections_by_event_id: dict[str, dict[str, Any]] = {}
        self.detections_list: list[dict[str, Any]] = []

        # Attack paths: path_id → dict
        self.paths_by_id: dict[str, dict[str, Any]] = {}
        self.paths_list: list[dict[str, Any]] = []

        # Graph
        self.graph_data: dict[str, Any] = {}
        self.graph_nodes: list[dict[str, Any]] = []
        self.graph_edges: list[dict[str, Any]] = []

        # Canonical events
        self.canonical_list: list[dict[str, Any]] = []

        # Rule index: rule_id → rule_title + technique
        self.rule_index: dict[str, dict[str, str]] = {}

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    def load(
        self,
        evidence_path: Path,
        detections_path: Path,
        graph_path: Path,
        attack_paths_path: Path,
        canonical_path: Path,
    ) -> None:
        """Load all artifacts.  Safe to call multiple times (reloads)."""
        self.evidence_by_id = {}
        self.evidence_list = []
        self.detections_by_event_id = {}
        self.detections_list = []
        self.paths_by_id = {}
        self.paths_list = []
        self.graph_data = {}
        self.graph_nodes = []
        self.graph_edges = []
        self.canonical_list = []
        self.rule_index = {}

        # --- Evidence ---
        if evidence_path.exists():
            with open(evidence_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        pkt = json.loads(line)
                        self.evidence_list.append(pkt)
                        self.evidence_by_id[pkt["path_id"]] = pkt

        # --- Detections ---
        if detections_path.exists():
            with open(detections_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        det = json.loads(line)
                        self.detections_list.append(det)
                        self.detections_by_event_id[det["event_id"]] = det
                        # Index rules encountered
                        for rm in det.get("rule_matches", []):
                            rid = rm.get("rule_id", "")
                            if rid and rid not in self.rule_index:
                                self.rule_index[rid] = {
                                    "rule_title": rm.get("rule_title", rid),
                                    "technique": rm.get("attack_technique", ""),
                                }

        # --- Attack paths ---
        if attack_paths_path.exists():
            with open(attack_paths_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        pth = json.loads(line)
                        self.paths_list.append(pth)
                        self.paths_by_id[pth["path_id"]] = pth

        # --- Graph ---
        if graph_path.exists():
            with open(graph_path, encoding="utf-8") as f:
                self.graph_data = json.load(f)
            self.graph_nodes = self.graph_data.get("nodes", [])
            # nx link_data format: adjacency list → flatten to edge list
            self._flatten_graph_edges()

        # --- Canonical ---
        if canonical_path.exists():
            with open(canonical_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        self.canonical_list.append(json.loads(line))

        self._loaded = True

    def _flatten_graph_edges(self) -> None:
        """
        networkx node_link_data format stores edges in a top-level 'links' or 'edges' key.
        """
        self.graph_edges = []
        links = self.graph_data.get("links") or self.graph_data.get("edges") or []
        for link in links:
            self.graph_edges.append(link)


    # ------------------------------------------------------------------
    # Convenience accessors
    # ------------------------------------------------------------------

    def get_evidence(self, path_id: str) -> dict[str, Any] | None:
        return self.evidence_by_id.get(path_id)

    def get_path(self, path_id: str) -> dict[str, Any] | None:
        return self.paths_by_id.get(path_id)

    def get_detection(self, event_id: str) -> dict[str, Any] | None:
        return self.detections_by_event_id.get(event_id)

    @property
    def total_evidence(self) -> int:
        return len(self.evidence_list)

    @property
    def total_paths(self) -> int:
        return len(self.paths_list)

    @property
    def total_events(self) -> int:
        return len(self.detections_list)

    @property
    def total_entities(self) -> int:
        return len(self.graph_nodes)

    @property
    def total_graph_edges(self) -> int:
        return len(self.graph_edges)

    def load_dynamic_packets(
        self,
        packets: list[dict[str, Any]],
        detections: list[dict[str, Any]],
        paths: list[dict[str, Any]],
        graph_nodes: list[dict[str, Any]],
        graph_edges: list[dict[str, Any]],
    ) -> None:
        """
        Replace the loader's in-memory index with newly processed E2E pipeline outputs.
        """
        # Replace evidence packets
        self.evidence_by_id = {pkt["path_id"]: pkt for pkt in packets if "path_id" in pkt}
        self.evidence_list = list(packets)

        # Replace detections
        self.detections_by_event_id = {det["event_id"]: det for det in detections if "event_id" in det}
        self.detections_list = list(detections)

        # Re-index rules
        self.rule_index = {}
        for det in detections:
            for rm in det.get("rule_matches", []):
                rid = rm.get("rule_id", "")
                if rid and rid not in self.rule_index:
                    self.rule_index[rid] = {
                        "rule_title": rm.get("rule_title", rid),
                        "technique": rm.get("attack_technique", ""),
                    }

        # Replace attack paths
        self.paths_by_id = {p["path_id"]: p for p in paths if "path_id" in p}
        self.paths_list = list(paths)

        # Replace graph nodes and edges
        self.graph_nodes = list(graph_nodes)
        self.graph_edges = list(graph_edges)
        self.graph_data = {"nodes": graph_nodes, "links": graph_edges}


