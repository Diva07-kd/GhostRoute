"""
GhostRoute — Kerberos Authentication Event Dictionary (Event IDs 4768, 4769)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "4768": WindowsEventMetadata(
        event_id="4768",
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
        category="Kerberos Authentication Service",
        severity="Low",
        description="A Kerberos authentication ticket (TGT) was requested.",
        trigger_conditions="Logged on Domain Controllers when a user requests a Ticket Granting Ticket (TGT).",
        important_fields=["TargetUserName", "TargetDomainName", "IpAddress", "TicketEncryptionType"],
        typical_frequency="High",
        common_false_positives=["Standard domain logins during business startup hours"],
        recommended_investigation=[
            "Inspect TicketEncryptionType. RC4 (0x17) indicates weaker encryption and potential AS-REP roasting."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768"],
        ossem=OSSEMMapping(
            event_name="tgt_request",
            mapped_fields={
                "TargetUserName": "user.name",
                "IpAddress": "network.source_ip",
                "TicketEncryptionType": "auth.mechanism",
            }
        ),
        attack=AttackMapping(
            techniques=["T1558", "T1558.004"],
            data_source="Active Directory",
            data_component="Credential Request"
        )
    ),
    "4769": WindowsEventMetadata(
        event_id="4769",
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
        category="Kerberos Service Ticket Operations",
        severity="Low",
        description="A Kerberos service ticket was requested.",
        trigger_conditions="Logged on Domain Controllers when a user requests a Ticket Granting Service (TGS) ticket for a resource.",
        important_fields=["TargetUserName", "ServiceName", "IpAddress", "TicketEncryptionType"],
        typical_frequency="High",
        common_false_positives=["Standard access to fileshares, databases, or intranets"],
        recommended_investigation=[
            "Audit for RC4 ticket encryption type (0x17), which suggests Kerberoasting activity.",
            "Compare the rate of requests from a single IP to typical user baselines."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769"],
        ossem=OSSEMMapping(
            event_name="tgs_request",
            mapped_fields={
                "TargetUserName": "user.name",
                "ServiceName": "service.name",
                "IpAddress": "network.source_ip",
                "TicketEncryptionType": "auth.mechanism",
            }
        ),
        attack=AttackMapping(
            techniques=["T1558.003"],
            data_source="Active Directory",
            data_component="Credential Request"
        )
    )
}
