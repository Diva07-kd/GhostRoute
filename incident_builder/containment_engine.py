"""
GhostRoute — Containment Action Engine
========================================
Generates tactical containment steps (isolation, blockings, killings) for active threats.
"""

from __future__ import annotations

from typing import List
from incident_builder.models import ContainmentRecommendation
from attack_graph.models import AttackGraph, AttackNode


class ContainmentEngine:
    """
    Formulates short-term containment responses based on graph nodes.
    """

    def generate_containment_plan(self, graph: AttackGraph) -> List[ContainmentRecommendation]:
        """Examine graph entities and formulate action plans."""
        actions: List[ContainmentRecommendation] = []

        for node in graph.nodes:
            t = node.node_type
            name = node.name

            if t == "Host":
                actions.append(
                    ContainmentRecommendation(
                        action_type="isolate_host",
                        target=name,
                        description=f"Isolate host {name} from the active network to prevent lateral movement propagation.",
                        priority="immediate"
                    )
                )
                actions.append(
                    ContainmentRecommendation(
                        action_type="collect_memory",
                        target=name,
                        description=f"Acquire physical volatile memory dump from host {name} for forensic triage.",
                        priority="high"
                    )
                )

            elif t == "User":
                actions.append(
                    ContainmentRecommendation(
                        action_type="disable_user",
                        target=name,
                        description=f"Disable compromised user account: {name} in Active Directory/IAM.",
                        priority="immediate"
                    )
                )
                actions.append(
                    ContainmentRecommendation(
                        action_type="reset_password",
                        target=name,
                        description=f"Revoke all active sessions and force password reset for user: {name}.",
                        priority="high"
                    )
                )

            elif t == "Process":
                # Check for malicious execution commands
                cmd = str(node.properties.get("command_line", "")).lower()
                if "mimikatz" in name.lower() or "lsass" in cmd or "psexec" in cmd:
                    actions.append(
                        ContainmentRecommendation(
                            action_type="kill_process",
                            target=f"{name}:{node.properties.get('pid', 0)}",
                            description=f"Terminate process {name} (PID: {node.properties.get('pid')}) executing suspicious commands.",
                            priority="immediate"
                        )
                    )

            elif t == "IP":
                actions.append(
                    ContainmentRecommendation(
                        action_type="block_ip",
                        target=name,
                        description=f"Add firewall rule to block all inbound and outbound traffic to external IP: {name}.",
                        priority="high"
                    )
                )

            elif t == "Domain":
                actions.append(
                    ContainmentRecommendation(
                        action_type="block_domain",
                        target=name,
                        description=f"Update DNS sinkhole or web gateway blocklist to sinkhole domain: {name}.",
                        priority="high"
                    )
                )

        # Ensure we always recommend preserving evidence
        actions.append(
            ContainmentRecommendation(
                action_type="preserve_evidence",
                target="all compromised systems",
                description="Preserve EVTX audit logs, MFT, and forensic artifacts across all affected hosts.",
                priority="medium"
            )
        )

        return actions
