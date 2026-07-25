"""
GhostRoute — Attack Path Scoring
=================================
Heuristic scoring and ranking formula for reconstructed AttackPaths.
Computes path confidence based on continuous anomaly scores, rule matches,
and path length corroboration.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import PathHop

# Explicit, documented heuristic weights
NEUTRAL_ANOMALY_SCORE = 0.0
"""Default anomaly intensity score for events without ML anomaly scoring."""

RULE_MATCH_BONUS_WEIGHT = 0.2
"""Bonus score multiplier per Sigma rule signature match."""

LENGTH_BONUS_WEIGHT = 0.05
"""Bonus score multiplier per hop in the chain to prioritize multi-hop corroboration."""


import math


def score_path(hops: list[PathHop]) -> float:
    """
    Compute a weighted score for a reconstructed path:
    Score = 0.45 * Campaign Continuity + 0.25 * Rule Evidence + 0.20 * Anomaly Evidence + 0.10 * Temporal Consistency
    """
    if not hops:
        return 0.0

    # Reconstruct EvidenceItems from PathHops
    from ghostroute.confidence.evidence_model import EvidenceItem
    from ghostroute.confidence.confidence_model import ProbabilisticEvidenceConfidenceModel

    evidence_items = []
    for h in hops:
        # 1. Rule match evidence
        for rule in h.rule_match_ids:
            evidence_items.append(
                EvidenceItem.build(
                    evidence_id=rule,
                    evidence_type=h.event_type,
                    evidence_source="sigma",
                    timestamp=h.timestamp,
                    affected_entity=h.src_entity,
                    confidence=1.0,
                    explainability=f"Sigma rule match: {rule}",
                )
            )
        # 2. Anomaly score evidence
        if h.anomaly_score is not None:
            # Map IF anomaly score typically in [-0.5, 0.5] to [0.0, 1.0]
            norm_anomaly = max(0.0, min(1.0, 0.5 - float(h.anomaly_score)))
            evidence_items.append(
                EvidenceItem.build(
                    evidence_id=f"anomaly-{h.event_id}",
                    evidence_type=h.event_type,
                    evidence_source="autoencoder",
                    timestamp=h.timestamp,
                    affected_entity=h.src_entity,
                    confidence=norm_anomaly,
                    explainability=f"Anomaly detection raw score: {h.anomaly_score}",
                )
            )

    res = ProbabilisticEvidenceConfidenceModel.evaluate_route_confidence(
        hops=hops,
        evidence_items=evidence_items,
    )
    return float(res["route_confidence"])

