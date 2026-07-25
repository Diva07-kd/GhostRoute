"""
GhostRoute — NTLM Authentication Event Dictionary (Event ID 8002)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "8002": WindowsEventMetadata(
        event_id="8002",
        provider="Microsoft-Windows-NTLM",
        channel="Microsoft-Windows-NTLM/Operational",
        category="NTLM Authentication",
        severity="Low",
        description="NTLM outgoing authentication validation.",
        trigger_conditions="Logged when NTLM is used for outgoing authentication request.",
        important_fields=["TargetName", "UserName", "ProcessName"],
        typical_frequency="Medium",
        common_false_positives=["Legacy applications requiring NTLM auth"],
        recommended_investigation=[
            "Inspect the ProcessName that triggered NTLM auth to check for legacy service accounts or credentials leakage."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers"],
        ossem=OSSEMMapping(
            event_name="ntlm_auth",
            mapped_fields={
                "UserName": "user.name",
                "ProcessName": "process.name",
            }
        ),
        attack=AttackMapping(
            techniques=["T1550.002", "T1110"],
            data_source="Authentication Server",
            data_component="Authentication Request"
        )
    )
}
