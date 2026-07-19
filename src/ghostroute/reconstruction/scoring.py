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


def score_path(hops: list[PathHop]) -> float:
    """
    Compute a heuristic score for a reconstructed path.

    Score = Mean(-AnomalyScore) + RuleMatchesBonus + PathLengthBonus

    Parameters
    ----------
    hops: List of PathHop objects.

    Returns
    -------
    Path score float (higher indicates higher confidence attack path).
    """
    if not hops:
        return 0.0

    # 1. Anomaly score component
    # Negate raw anomaly score (more negative = more anomalous -> higher positive contribution)
    anomaly_sum = sum(
        -h.anomaly_score if h.anomaly_score is not None else -NEUTRAL_ANOMALY_SCORE
        for h in hops
    )
    mean_anomaly = anomaly_sum / len(hops)

    # 2. Rule match bonus component (scales linearly with matches count)
    rule_bonus = sum(
        len(h.rule_match_ids) * RULE_MATCH_BONUS_WEIGHT
        for h in hops
    )

    # 3. Path length component
    length_bonus = LENGTH_BONUS_WEIGHT * len(hops)

    return float(mean_anomaly + rule_bonus + length_bonus)

