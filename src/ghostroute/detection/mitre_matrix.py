"""
GhostRoute — MITRE ATT&CK Enterprise Matrix Risk Mapper
=========================================================
Aggregates detection results, LightGBM technique predictions, and Sigma rule matches
into an enterprise MITRE ATT&CK 14-tactic risk posture summary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import structlog

if TYPE_CHECKING:
    from ghostroute.detection.schema import DetectionResult

log = structlog.get_logger(__name__)

# Complete 14 ATT&CK Enterprise Tactics
TACTICS_IN_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

# Mapping technique prefix/ID -> Tactic
TECHNIQUE_MAP: dict[str, str] = {
    # Reconnaissance
    "T1595": "Reconnaissance", "T1592": "Reconnaissance", "T1590": "Reconnaissance",
    # Resource Development
    "T1583": "Resource Development", "T1584": "Resource Development",
    # Initial Access
    "T1190": "Initial Access", "T1566": "Initial Access", "T1133": "Initial Access",
    # Execution
    "T1059": "Execution", "T1053": "Execution", "T1047": "Execution", "T1204": "Execution",
    # Persistence
    "T1078": "Persistence", "T1098": "Persistence", "T1136": "Persistence", "T1547": "Persistence",
    # Privilege Escalation
    "T1068": "Privilege Escalation", "T1134": "Privilege Escalation", "T1548": "Privilege Escalation",
    # Defense Evasion
    "T1036": "Defense Evasion", "T1055": "Defense Evasion", "T1562": "Defense Evasion", "T1070": "Defense Evasion",
    # Credential Access
    "T1003": "Credential Access", "T1110": "Credential Access", "T1557": "Credential Access", "T1558": "Credential Access",
    # Discovery
    "T1087": "Discovery", "T1082": "Discovery", "T1069": "Discovery", "T1049": "Discovery",
    # Lateral Movement
    "T1021": "Lateral Movement", "T1570": "Lateral Movement", "T1534": "Lateral Movement",
    # Collection
    "T1005": "Collection", "T1039": "Collection", "T1114": "Collection",
    # Command and Control
    "T1071": "Command and Control", "T1095": "Command and Control", "T1105": "Command and Control",
    # Exfiltration
    "T1041": "Exfiltration", "T1048": "Exfiltration", "T1567": "Exfiltration",
    # Impact
    "T1485": "Impact", "T1486": "Impact", "T1490": "Impact",
}


@dataclass
class TacticSummary:
    """Summary of threat activity within a single MITRE tactic."""

    tactic_name: str
    event_count: int = 0
    max_confidence: float = 0.0
    techniques_detected: set[str] = field(default_factory=set)
    risk_level: str = "LOW"  # LOW | MEDIUM | HIGH | CRITICAL

    def update_risk(self) -> None:
        if self.max_confidence >= 0.80 or self.event_count >= 5:
            self.risk_level = "CRITICAL"
        elif self.max_confidence >= 0.65 or self.event_count >= 3:
            self.risk_level = "HIGH"
        elif self.max_confidence >= 0.40 or self.event_count >= 1:
            self.risk_level = "MEDIUM"
        else:
            self.risk_level = "LOW"


@dataclass
class MitreMatrixReport:
    """Complete 14-Tactic MITRE ATT&CK Matrix Posture Report."""

    tactics: dict[str, TacticSummary] = field(default_factory=dict)
    total_flagged_events: int = 0
    overall_enterprise_risk: float = 0.0
    active_tactics_count: int = 0


class MitreAttackMatrix:
    """
    Maps detection results to MITRE ATT&CK Enterprise Matrix.
    """

    @staticmethod
    def get_tactic_for_technique(technique_id: str | None) -> str:
        """Map technique string (e.g. T1059.001) to ATT&CK Tactic name."""
        if not technique_id or technique_id == "benign":
            return "Unknown"
        if technique_id in TECHNIQUE_MAP:
            return TECHNIQUE_MAP[technique_id]
        prefix = technique_id.split(".")[0]
        return TECHNIQUE_MAP.get(prefix, "Unknown")

    def build_matrix_summary(
        self, detection_results: list[DetectionResult]
    ) -> MitreMatrixReport:
        """
        Build a complete MITRE ATT&CK matrix summary report from detection results.

        Parameters
        ----------
        detection_results: list of DetectionResult objects

        Returns
        -------
        MitreMatrixReport
        """
        tactics_summary = {t: TacticSummary(tactic_name=t) for t in TACTICS_IN_ORDER}
        flagged_count = 0

        for res in detection_results:
            if not res.is_flagged:
                continue

            flagged_count += 1
            technique = (
                res.campaign_link_prediction.predicted_class
                if res.campaign_link_prediction
                else None
            )

            # Check rule matches for techniques if prediction is absent
            if not technique and res.rule_matches:
                for match in res.rule_matches:
                    if match.attack_technique:
                        technique = match.attack_technique
                        break

            tactic_name = self.get_tactic_for_technique(technique)
            if tactic_name in tactics_summary:
                ts = tactics_summary[tactic_name]
                ts.event_count += 1
                ts.max_confidence = max(ts.max_confidence, res.confidence_score)
                if technique:
                    ts.techniques_detected.add(technique)
                ts.update_risk()

        active_count = sum(1 for ts in tactics_summary.values() if ts.event_count > 0)
        overall_risk = (
            sum(ts.max_confidence for ts in tactics_summary.values() if ts.event_count > 0)
            / max(active_count, 1)
        )

        log.info(
            "mitre_matrix_built",
            flagged_events=flagged_count,
            active_tactics=active_count,
            overall_risk=round(overall_risk, 3),
        )

        return MitreMatrixReport(
            tactics=tactics_summary,
            total_flagged_events=flagged_count,
            overall_enterprise_risk=round(overall_risk, 3),
            active_tactics_count=active_count,
        )
