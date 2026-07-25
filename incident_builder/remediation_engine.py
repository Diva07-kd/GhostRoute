"""
GhostRoute — Remediation Engine
=================================
Formulates long-term remediation recommendations (persistence wipe, patches, config cleaning).
"""

from __future__ import annotations

from typing import List
from incident_builder.models import RemediationRecommendation
from attack_graph.models import AttackGraph, AttackNode


class RemediationEngine:
    """
    Formulates recovery and hardening steps from graph nodes.
    """

    def generate_remediation_plan(self, graph: AttackGraph) -> List[RemediationRecommendation]:
        """Examine entities and suggest remediation steps."""
        actions: List[RemediationRecommendation] = []

        for node in graph.nodes:
            t = node.node_type
            name = node.name

            if t == "User":
                actions.append(
                    RemediationRecommendation(
                        action_type="rotate_credential",
                        target=name,
                        description=f"Rotate Active Directory credentials and configure multi-factor authentication (MFA) for user {name}.",
                        priority="high"
                    )
                )

            elif t == "Registry":
                actions.append(
                    RemediationRecommendation(
                        action_type="registry_cleanup",
                        target=name,
                        description=f"Remove registry persistence modifications at key path: {name}.",
                        priority="medium"
                    )
                )

            elif t == "Scheduled Task":
                actions.append(
                    RemediationRecommendation(
                        action_type="persistence_removal",
                        target=name,
                        description=f"Delete scheduled task: {name} configured for execution persistence.",
                        priority="high"
                    )
                )

            elif t == "Service":
                actions.append(
                    RemediationRecommendation(
                        action_type="persistence_removal",
                        target=name,
                        description=f"Remove or re-configure service: {name} installed by attackers.",
                        priority="high"
                    )
                )
                actions.append(
                    RemediationRecommendation(
                        action_type="service_restoration",
                        target=name,
                        description=f"Validate baseline hash integrity and restore standard service config for: {name}.",
                        priority="medium"
                    )
                )

            elif t == "Hash":
                actions.append(
                    RemediationRecommendation(
                        action_type="malware_removal",
                        target=name,
                        description=f"Wipe binary with hash {name} from host disk storage and verify endpoint protection signatures.",
                        priority="high"
                    )
                )

        # General recovery recommendations
        actions.append(
            RemediationRecommendation(
                action_type="patch",
                target="OS / Remote Access Tools",
                description="Apply security patches to remote access gateways, RDP server configs, and domain controllers.",
                priority="high"
            )
        )
        actions.append(
            RemediationRecommendation(
                action_type="recovery_steps",
                target="Intrusion baseline",
                description="Review privilege assignment configurations, audit logs, and restore clean backups where appropriate.",
                priority="medium"
            )
        )

        return actions
