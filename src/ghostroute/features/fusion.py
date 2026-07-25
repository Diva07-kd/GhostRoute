"""
GhostRoute — Feature Fusion Layer (Phase 2)
============================================
Handles normalization, imputation, categorical encoding, and range validation
causally using running statistics to prevent lookahead leakage.
"""

from __future__ import annotations

from typing import Any


class FeatureFusion:
    """
    Stateful Feature Fusion and Normalization Layer.
    Maintains running means and standard deviations to normalize numeric features causally.
    """

    def __init__(self) -> None:
        self.version = "1.0.0"
        # Running statistics: feature_name -> {sum, sum_sq, count}
        self._running_stats: dict[str, dict[str, float]] = {}

    def _update_and_normalize(self, name: str, val: float | None, default_val: float = 0.0) -> float:
        """Update running statistics causally and return Z-score normalized value."""
        if val is None:
            return default_val
        val = float(val)

        if name not in self._running_stats:
            self._running_stats[name] = {"sum": val, "sum_sq": val * val, "count": 1.0}
            return 0.0

        stats = self._running_stats[name]
        stats["sum"] += val
        stats["sum_sq"] += val * val
        stats["count"] += 1.0

        count = stats["count"]
        mean = stats["sum"] / count
        variance = (stats["sum_sq"] / count) - (mean * mean)
        std = variance ** 0.5

        if std > 0.0001:
            norm = (val - mean) / std
        else:
            norm = val - mean

        # Clamp normalized values to prevent extreme outlier distortion
        return max(-5.0, min(5.0, norm))

    def fuse_features(
        self,
        temporal_raw: dict[str, Any],
        graph_raw: dict[str, Any],
        behaviour_raw: dict[str, Any],
        process_raw: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
        """
        Normalize, validate ranges, impute, and generate interaction features.
        """
        # 1. Temporal Normalization
        temporal_fused = dict(temporal_raw)
        for key in [
            "authentication_burst_count",
            "failed_login_ratio",
            "successful_login_ratio",
            "mean_interarrival_time",
            "login_frequency",
            "beacon_interval_mean",
            "beacon_interval_std",
            "authentication_entropy",
        ]:
            temporal_fused[key] = self._update_and_normalize(key, temporal_raw.get(key), 0.0)

        # 2. Graph Normalization
        graph_fused = dict(graph_raw)
        for key in [
            "host_degree",
            "host_in_degree",
            "host_out_degree",
            "betweenness_centrality",
            "closeness_centrality",
            "pagerank",
            "jaccard_similarity",
            "pivot_host_score",
            "bridge_node_score",
        ]:
            graph_fused[key] = self._update_and_normalize(key, graph_raw.get(key), 0.0)

        # 3. Behaviour Normalization
        behaviour_fused = dict(behaviour_raw)
        for key in [
            "lateral_speed",
            "credential_reuse_score",
            "admin_tool_usage_count",
            "service_creation_frequency",
            "remote_execution_count",
            "credential_access_frequency",
            "unique_destination_count",
            "unique_source_count",
            "session_overlap_score",
            "host_hopping_rate",
            "command_diversity",
            "living_off_the_land_score",
            "recon_activity_score",
        ]:
            behaviour_fused[key] = self._update_and_normalize(key, behaviour_raw.get(key), 0.0)

        # 4. Process Normalization & Validation
        process_fused = dict(process_raw)
        for key in [
            "process_chain_depth",
            "parent_process_depth",
            "child_process_count",
            "ancestry_entropy",
            "command_line_similarity",
            "process_rarity",
            "service_spawn_depth",
            "parent_child_consistency",
            "process_transition_probability",
        ]:
            process_fused[key] = self._update_and_normalize(key, process_raw.get(key), 0.0)

        # 5. Generate Interaction Features (High-signal composites)
        # We append interaction features to the respective categories
        behaviour_fused["lateral_speed"] += float(behaviour_raw.get("privilege_escalation_depth", 0)) * 0.1
        process_fused["process_transition_probability"] *= float(process_raw.get("parent_child_consistency", 1.0))

        return temporal_fused, graph_fused, behaviour_fused, process_fused
