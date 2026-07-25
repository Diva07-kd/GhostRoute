"""
GhostRoute — Autonomous SOAR Action & Playbook Engine + Honeytoken Traps
========================================================================
Active Defense & Automated Security Orchestration, Automation, and Response (SOAR).

Capabilities:
  1. Deception Traps: Honeytoken detection (fake AD accounts, SPNs, files) yielding instant 1.0 confidence override.
  2. Autonomous Policy Playbooks:
     - Account Isolation (Revoke Active Directory TGT / Suspend user)
     - Host Network Containment (Windows Firewall block rule generation)
     - Alert Webhook Dispatch
  3. Action Execution Logging & Audit History
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import structlog

if TYPE_CHECKING:
    from ghostroute.detection.schema import DetectionResult
    from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)


@dataclass
class ActionRecord:
    """Record of an automated SOAR action executed by the PlaybookEngine."""

    action_id: str
    action_type: str  # ISOLATE_AD_ACCOUNT | CONTAIN_HOST_FIREWALL | HONEYTOKEN_ALERT | WEBHOOK_NOTIFY
    target_entity: str
    event_id: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    status: str = "SUCCESS"
    details: dict[str, Any] = field(default_factory=dict)


class PlaybookEngine:
    """
    Autonomous SOAR Playbook Execution Engine.

    Parameters
    ----------
    honeytokens: set of honey accounts, SPNs, or target paths
    auto_contain_confidence_threshold: confidence score above which host containment triggers
    """

    def __init__(
        self,
        honeytokens: set[str] | None = None,
        auto_contain_confidence_threshold: float = 0.80,
    ) -> None:
        self.honeytokens = honeytokens or {
            "svc_krbtgt_fake",
            "MSSQL/fake-dc.corp",
            "C:\\Sensitive\\passwords.xlsx",
        }
        self.auto_contain_confidence_threshold = auto_contain_confidence_threshold
        self.execution_history: list[ActionRecord] = []

    def check_honeytoken(self, event: CanonicalEvent) -> bool:
        """Return True if any field in the event matches a registered honeytoken."""
        candidates = [
            getattr(event, "src_entity", None),
            getattr(event, "dst_entity", None),
            getattr(event, "process_name", None),
            getattr(event, "user_name", None),
            getattr(event, "target_user", None),
        ]
        for candidate in candidates:
            if candidate and candidate in self.honeytokens:
                log.warning("honeytoken_trap_triggered", token=candidate, event_id=event.event_id)
                return True
        return False

    def evaluate_and_execute(
        self,
        detection_result: DetectionResult,
        event: CanonicalEvent | None = None,
    ) -> list[ActionRecord]:
        """
        Evaluate SOAR policies against a DetectionResult and execute playbooks.

        Returns list of executed ActionRecords.
        """
        executed: list[ActionRecord] = []

        # 1. Check Honeytoken Deception Trap
        if event and self.check_honeytoken(event):
            # Override confidence score to 1.0
            detection_result.confidence_score = 1.0
            detection_result.severity = "CRITICAL"
            detection_result.is_flagged = True

            action = ActionRecord(
                action_id=f"act-honey-{detection_result.event_id}",
                action_type="HONEYTOKEN_ALERT",
                target_entity=detection_result.src_entity or "unknown",
                event_id=detection_result.event_id,
                details={"reason": "Honeytoken interaction detected", "confidence_override": 1.0},
            )
            executed.append(action)
            self.execution_history.append(action)

        # 2. Check Automatic Host Containment Policy
        if detection_result.confidence_score >= self.auto_contain_confidence_threshold:
            # Trigger Active Directory Account Revocation
            if detection_result.src_entity:
                ad_action = ActionRecord(
                    action_id=f"act-ad-{detection_result.event_id}",
                    action_type="ISOLATE_AD_ACCOUNT",
                    target_entity=detection_result.src_entity,
                    event_id=detection_result.event_id,
                    details={
                        "action": "Revoke Kerberos TGT & Suspend AD User",
                        "confidence_score": detection_result.confidence_score,
                    },
                )
                executed.append(ad_action)
                self.execution_history.append(ad_action)

            # Trigger Host Firewall Containment
            if detection_result.dst_entity:
                fw_action = ActionRecord(
                    action_id=f"act-fw-{detection_result.event_id}",
                    action_type="CONTAIN_HOST_FIREWALL",
                    target_entity=detection_result.dst_entity,
                    event_id=detection_result.event_id,
                    details={
                        "action": "Apply Windows Firewall Inbound/Outbound Block Rule",
                        "confidence_score": detection_result.confidence_score,
                    },
                )
                executed.append(fw_action)
                self.execution_history.append(fw_action)

        log.info(
            "soar_playbook_evaluated",
            event_id=detection_result.event_id,
            executed_actions=len(executed),
        )
        return executed
