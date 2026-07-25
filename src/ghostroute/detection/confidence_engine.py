"""
GhostRoute — Confidence Engine
================================
The ConfidenceEngine aggregates signals from all detection layers into a single
weighted confidence score per event, replacing the simple boolean is_flagged logic.

Detection signals and their default weights:
  - Sigma rule match score:    0.20  (discrete: 0 or 1 per match, capped at 1)
  - AutoEncoder anomaly score: 0.25  (normalized reconstruction error)
  - Isolation Forest score:    0.15  (normalized: 1.0 = most anomalous)
  - LightGBM probability:      0.20  (model-predicted probability of attack class)
  - Threat Intel score:        0.15  (IOC match score from ThreatIntelLookup)
  - UEBA score:                0.05  (behavioral deviation from entity baseline)

Alert thresholds:
  confidence >= 0.65 → HIGH alert
  confidence >= 0.40 → MEDIUM alert
  confidence  < 0.40 → suppressed (no alert noise)

Weights are tunable via the weights parameter.

Usage:
    engine = ConfidenceEngine()
    confidence = engine.compute(
        sigma_score=1.0,
        ae_score=0.82,
        if_score=0.60,
        lgbm_score=0.91,
        ti_score=0.75,
        ueba_score=0.55,
    )
    # → ConfidenceResult(score=0.815, level="HIGH", is_flagged=True)
"""

from __future__ import annotations

from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Alert levels
# ---------------------------------------------------------------------------

class AlertLevel:
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    SUPPRESSED = "SUPPRESSED"


# ---------------------------------------------------------------------------
# Output schema
# ---------------------------------------------------------------------------


@dataclass
class ConfidenceResult:
    """The output of the ConfidenceEngine for one event."""

    event_id: str
    score: float                         # 0.0 – 1.0
    alert_level: str = AlertLevel.SUPPRESSED
    is_flagged: bool = False
    signal_breakdown: dict[str, float] = field(default_factory=dict)
    severity: str = "LOW"
    kill_chain_stage: str = "Unknown"

    def __post_init__(self) -> None:
        if self.score >= 0.80:
            self.alert_level = AlertLevel.HIGH
            self.severity = "CRITICAL"
            self.is_flagged = True
        elif self.score >= 0.65:
            self.alert_level = AlertLevel.HIGH
            self.severity = "HIGH"
            self.is_flagged = True
        elif self.score >= 0.40:
            self.alert_level = AlertLevel.MEDIUM
            self.severity = "MEDIUM"
            self.is_flagged = True
        elif self.score >= 0.20:
            self.alert_level = AlertLevel.LOW
            self.severity = "LOW"
            self.is_flagged = False  # low confidence — suppress
        else:
            self.alert_level = AlertLevel.SUPPRESSED
            self.severity = "LOW"
            self.is_flagged = False


# ---------------------------------------------------------------------------
# Kill Chain Stage inference
# ---------------------------------------------------------------------------

_TECHNIQUE_TO_KILL_CHAIN: dict[str, str] = {
    # Reconnaissance
    "T1595": "Reconnaissance", "T1592": "Reconnaissance", "T1590": "Reconnaissance",
    # Initial Access
    "T1190": "Initial Access", "T1566": "Initial Access", "T1133": "Initial Access",
    # Execution
    "T1059": "Execution", "T1053": "Execution", "T1047": "Execution", "T1204": "Execution",
    # Persistence
    "T1078": "Persistence", "T1098": "Persistence", "T1136": "Persistence",
    "T1547": "Persistence", "T1543": "Persistence",
    # Privilege Escalation
    "T1068": "Privilege Escalation", "T1134": "Privilege Escalation",
    "T1548": "Privilege Escalation",
    # Defense Evasion
    "T1036": "Defense Evasion", "T1055": "Defense Evasion",
    "T1562": "Defense Evasion", "T1070": "Defense Evasion",
    # Credential Access
    "T1003": "Credential Access", "T1110": "Credential Access",
    "T1557": "Credential Access", "T1558": "Credential Access",
    # Lateral Movement
    "T1021": "Lateral Movement", "T1570": "Lateral Movement",
    "T1534": "Lateral Movement",
    # Collection
    "T1005": "Collection", "T1039": "Collection",
    # Exfiltration
    "T1041": "Exfiltration", "T1048": "Exfiltration",
    # Command & Control
    "T1071": "Command and Control", "T1095": "Command and Control",
    "T1105": "Command and Control",
}


def infer_kill_chain(predicted_technique: str | None, rule_techniques: list[str] | None = None) -> str:
    """Infer kill chain stage from MITRE ATT&CK technique ID or matched rules."""
    t_id = None
    if predicted_technique and predicted_technique.startswith("T"):
        t_id = predicted_technique
    elif rule_techniques:
        for rt in rule_techniques:
            if rt and rt.startswith("T"):
                t_id = rt
                break

    if not t_id:
        if predicted_technique == "malicious":
            return "Lateral Movement"
        return "Unknown"
    # Check exact match
    if t_id in _TECHNIQUE_TO_KILL_CHAIN:
        return _TECHNIQUE_TO_KILL_CHAIN[t_id]
    # Check prefix (e.g. T1059.001 → T1059)
    prefix = t_id[:5]
    return _TECHNIQUE_TO_KILL_CHAIN.get(prefix, "Unknown")


# ---------------------------------------------------------------------------
# Default weights
# ---------------------------------------------------------------------------

DEFAULT_WEIGHTS: dict[str, float] = {
    "sigma":        0.20,
    "autoencoder":  0.25,
    "isolation_forest": 0.15,
    "lightgbm":     0.20,
    "threat_intel": 0.15,
    "ueba":         0.05,
}


# ---------------------------------------------------------------------------
# Confidence Engine
# ---------------------------------------------------------------------------


class ConfidenceEngine:
    """
    Aggregates detection signals into a single weighted confidence score.

    Parameters
    ----------
    weights: dict overriding DEFAULT_WEIGHTS (must sum to ≤ 1.0)
    high_threshold: score above which event is HIGH alert (default 0.65)
    medium_threshold: score above which event is MEDIUM alert (default 0.40)
    """

    def __init__(
        self,
        weights: dict[str, float] | None = None,
        high_threshold: float = 0.65,
        medium_threshold: float = 0.40,
    ) -> None:
        self.weights = weights or dict(DEFAULT_WEIGHTS)
        self.high_threshold = high_threshold
        self.medium_threshold = medium_threshold

        # Validate weights sum
        total = sum(self.weights.values())
        if abs(total - 1.0) > 0.01:
            # Normalize automatically
            self.weights = {k: v / total for k, v in self.weights.items()}

    def compute(
        self,
        event_id: str,
        sigma_score: float = 0.0,
        ae_score: float = 0.0,
        if_score: float = 0.0,
        lgbm_score: float = 0.0,
        ti_score: float = 0.0,
        ueba_score: float = 0.0,
        predicted_technique: str | None = None,
        rule_techniques: list[str] | None = None,
    ) -> ConfidenceResult:
        """
        Compute the final confidence score from all detection signals.

        Parameters
        ----------
        event_id: str — the canonical event ID
        sigma_score: float [0.0–1.0] — from rule engine (1 if any rule matched)
        ae_score: float [0.0–1.0] — from AutoEncoder (normalized reconstruction error)
        if_score: float [0.0–1.0] — from Isolation Forest (1 = most anomalous)
        lgbm_score: float [0.0–1.0] — from LightGBM (predicted_probability)
        ti_score: float [0.0–1.0] — from ThreatIntelLookup
        ueba_score: float [0.0–1.0] — from UebaScorer
        predicted_technique: str | None — ATT&CK technique for kill chain stage inference
        rule_techniques: list[str] | None — list of matched rule technique tags

        Returns
        -------
        ConfidenceResult
        """
        # Clamp all inputs to [0.0, 1.0]
        def c(v: float) -> float:
            return max(0.0, min(1.0, float(v)))

        signals = {
            "sigma":            c(sigma_score),
            "autoencoder":      c(ae_score),
            "isolation_forest": c(if_score),
            "lightgbm":         c(lgbm_score),
            "threat_intel":     c(ti_score),
            "ueba":             c(ueba_score),
        }

        score = sum(self.weights.get(k, 0.0) * v for k, v in signals.items())
        score = min(score, 1.0)

        # Apply Platt calibration to event-level confidence score
        from ghostroute.confidence.calibration import ConfidenceCalibrator
        calibrated_score = ConfidenceCalibrator.platt_scaling(score)

        kill_chain = infer_kill_chain(predicted_technique, rule_techniques)

        result = ConfidenceResult(
            event_id=event_id,
            score=calibrated_score,
            signal_breakdown=signals,
            kill_chain_stage=kill_chain,
        )
        return result

    def compute_from_sigma_count(self, sigma_match_count: int) -> float:
        """
        Convert a count of Sigma rule matches to a [0.0–1.0] score.
        1 match → 0.5, 2+ matches → 1.0.
        """
        if sigma_match_count == 0:
            return 0.0
        if sigma_match_count == 1:
            return 0.5
        return min(1.0, 0.5 + 0.25 * (sigma_match_count - 1))

    @staticmethod
    def normalize_if_score(raw_if_score: float) -> float:
        """
        Normalize Isolation Forest raw score to [0.0–1.0].
        IF raw scores are typically in [-0.5, 0.5] where lower = more anomalous.
        Maps to: 1.0 = most anomalous, 0.0 = most normal.
        """
        # Typical IF score range: [-0.5, 0.5]
        # Anomalous events have low (negative) scores
        # Invert and normalize: (0.5 - raw) / 1.0 → [0.0, 1.0]
        return max(0.0, min(1.0, (0.5 - raw_if_score)))
