"""
GhostRoute — Attack Path Ranker
==================================
Computes priority rankings and severity scores for reconstructed attack paths.
"""

from __future__ import annotations

from typing import Dict, List
from attack_graph.models import AttackPath, AttackNode, AttackEdge
from attack_graph.kill_chain_mapper import KillChainMapper


class AttackPathRanker:
    """
    Ranks reconstructed attack paths using risk scores, detections, and timeline consistency.
    """

    def __init__(self) -> None:
        self.kill_chain_mapper = KillChainMapper()

    def rank_paths(
        self,
        paths: List[AttackPath],
        nodes_map: Dict[str, AttackNode],
        edges_map: Dict[str, AttackEdge]
    ) -> List[AttackPath]:
        """Rank and score a list of reconstructed attack paths."""
        ranked_paths: List[AttackPath] = []

        for path in paths:
            # 1. Analyze nodes along the path
            base_risk = 0.0
            detection_conf = 0.0
            evidence_conf = 0.0
            techniques = set()
            has_cti = False
            has_actor = False

            for nid in path.hops:
                node = nodes_map.get(nid)
                if not node:
                    continue

                # Risk score base
                node_risk = float(node.properties.get("risk_score", 0.0))
                base_risk = max(base_risk, node_risk)

                # Detections
                if node.node_type == "Detection":
                    detection_conf += 20.0
                    node_techs = node.properties.get("techniques", [])
                    techniques.update(node_techs)

                # Evidence
                if node.node_type == "Evidence":
                    evidence_conf += float(node.properties.get("confidence", 50.0))
                    node_techs = node.properties.get("techniques", [])
                    techniques.update(node_techs)

                # Threat Intelligence
                if node.node_type == "Threat Indicator":
                    has_cti = True
                    base_risk = max(base_risk, float(node.properties.get("risk_score", 50.0)))
                if node.node_type in ("Threat Actor", "Campaign", "Malware"):
                    has_actor = True

            # 2. Check Timeline Consistency & order
            # Hops should have ascending timestamps
            timestamps = []
            for eid in path.edges:
                edge = edges_map.get(eid)
                if edge and "timestamp" in edge.properties:
                    timestamps.append(edge.properties["timestamp"])

            timeline_consistent = True
            if len(timestamps) > 1:
                # Compare raw ISO strings chronologically
                for i in range(len(timestamps) - 1):
                    if timestamps[i] > timestamps[i+1]:
                        timeline_consistent = False
                        break

            # 3. Calculate rank components
            # Base risk weight (40%)
            # Detection confidence weight (20%, capped at 30)
            # Evidence quality weight (20%, capped at 30)
            # ATT&CK coverage weight (20%: 5 points per unique technique, capped at 20)
            det_score = min(detection_conf, 30.0)
            evd_score = min(evidence_conf / 2.0, 30.0)
            tech_score = min(len(techniques) * 5.0, 20.0)
            
            rank_score = (base_risk * 0.4) + (det_score + evd_score + tech_score)

            # CTI & Actor boosts
            if has_cti:
                rank_score += 10.0
            if has_actor:
                rank_score += 15.0

            # Penalty for timeline inconsistency
            if not timeline_consistent:
                rank_score -= 25.0

            final_rank = max(min(rank_score, 100.0), 0.0)
            
            # Confidence score calculation
            confidence = 50.0
            if detection_conf > 0:
                confidence += 20.0
            if evidence_conf > 100:
                confidence += 15.0
            if timeline_consistent:
                confidence += 15.0
            confidence = min(confidence, 100.0)

            ranked_paths.append(
                AttackPath(
                    hops=path.hops,
                    edges=path.edges,
                    path_rank=final_rank,
                    risk_score=max(base_risk, final_rank * 0.8),
                    confidence_score=confidence,
                    timeline_consistent=timeline_consistent
                )
            )

        # Sort paths by rank descending
        return sorted(ranked_paths, key=lambda x: x.path_rank, reverse=True)
