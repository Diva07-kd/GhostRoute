"""
GhostRoute — Risk Scoring
==========================
Calculates a unified threat risk score (0 to 100) and risk tier classification
for reconstructed lateral-movement paths.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from ghostroute.evidence.schema import HopEvidence

# Named weights for explicit justification
ANOMALY_WEIGHT = 30.0
"""Maximum contribution of negated continuous anomaly score intensity."""

AGREEMENT_WEIGHT = 40.0
"""Maximum contribution of classifier/signature agreement rate."""

DIVERSITY_WEIGHT = 10.0
"""Weight per unique ATT&CK technique observed in the path (capped at 3)."""

LENGTH_WEIGHT = 4.0
"""Weight per hop in the path (capped at 5)."""

# Tier Boundaries
LOW_THRESHOLD = 30.0
MEDIUM_THRESHOLD = 60.0
HIGH_THRESHOLD = 85.0


def calculate_risk_score(
    hops: list[HopEvidence],
) -> tuple[float, Literal["low", "medium", "high", "critical"]]:
    """
    Calculate risk score (0 to 100) and corresponding risk tier.

    Score = (Mean(-AnomalyScore) * 30) + (AgreementRate * 40) +
            (Min(TechniquesCount, 3) * 10) + (Min(HopsCount, 5) * 4)

    Parameters
    ----------
    hops: List of HopEvidence objects.

    Returns
    -------
    Tuple containing risk score (float) and risk tier (str).
    """
    if not hops:
        return 0.0, "low"

    # 1. Anomaly term
    # Negate anomaly score (Isolation Forest raw score is negative-oriented)
    anomaly_sum = sum(
        -h.anomaly_score if h.anomaly_score is not None else 0.0
        for h in hops
    )
    mean_neg_anomaly = anomaly_sum / len(hops)
    anomaly_term = mean_neg_anomaly * ANOMALY_WEIGHT

    # 2. Agreement term (fraction of hops where ML and rules agree)
    agreed_count = sum(1 for h in hops if h.ml_agreement == "agrees")
    agreement_rate = agreed_count / len(hops)
    agreement_term = agreement_rate * AGREEMENT_WEIGHT

    # 3. Technique diversity term (count unique non-benign ML predictions)
    techniques = {
        h.ml_predicted_technique
        for h in hops
        if h.ml_predicted_technique and h.ml_predicted_technique != "benign"
    }
    diversity_term = min(len(techniques), 3) * DIVERSITY_WEIGHT

    # 4. Length term
    length_term = min(len(hops), 5) * LENGTH_WEIGHT

    raw_score = anomaly_term + agreement_term + diversity_term + length_term
    # Bound to [0.0, 100.0] range
    risk_score = float(max(0.0, min(raw_score, 100.0)))

    # Determine risk tier
    if risk_score < LOW_THRESHOLD:
        tier: Literal["low", "medium", "high", "critical"] = "low"
    elif risk_score < MEDIUM_THRESHOLD:
        tier = "medium"
    elif risk_score < HIGH_THRESHOLD:
        tier = "high"
    else:
        tier = "critical"

    return risk_score, tier
