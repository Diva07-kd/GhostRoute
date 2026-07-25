"""
GhostRoute — Risk Summary Engine
===================================
Generates human-readable titles and risk assessment summaries for incident investigations.
"""

from __future__ import annotations

from typing import List


class RiskSummaryEngine:
    """
    Summarizes threat profiles and formulates professional analyst descriptions.
    """

    def get_summary_title(
        self,
        threat_actors: List[str],
        malware_families: List[str],
        techniques: List[str],
        affected_hosts: List[str]
    ) -> str:
        """Formulate a concise title for the incident investigation."""
        actor_part = threat_actors[0] if threat_actors else "Unknown Actor"
        malware_part = malware_families[0] if malware_families else "Suspicious Activity"
        host_count = len(affected_hosts)
        
        target_suffix = f"on {affected_hosts[0]}" if host_count == 1 else f"across {host_count} hosts"
        
        if threat_actors and malware_families:
            return f"Active Campaign by {actor_part} utilizing {malware_part} {target_suffix}"
        elif malware_families:
            return f"Potential {malware_part} Infection {target_suffix}"
        elif techniques:
            return f"Suspicious Execution Pattern ({techniques[0]}) {target_suffix}"
        else:
            return f"Security Intrusion Session {target_suffix}"

    def generate_risk_description(
        self,
        severity: str,
        affected_hosts: List[str],
        techniques: List[str]
    ) -> str:
        """Construct a high-level impact description summary."""
        hosts_str = ", ".join(affected_hosts)
        tech_str = ", ".join(techniques) if techniques else "unknown techniques"
        
        return (
            f"An intrusion classified under {severity.upper()} severity is currently active across "
            f"hosts: [{hosts_str}]. The attacker demonstrated patterns matching "
            f"techniques: [{tech_str}]. Immediate containment and log preservation is recommended."
        )
