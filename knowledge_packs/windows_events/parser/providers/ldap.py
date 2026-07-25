"""
GhostRoute — LDAP Event Dictionary (Event ID 2889)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "2889": WindowsEventMetadata(
        event_id="2889",
        provider="Microsoft-Windows-ActiveDirectory_DomainService",
        channel="Directory Service",
        category="LDAP Interface",
        severity="Low",
        description="Unsigned LDAP bind request over cleartext TCP port 389.",
        trigger_conditions="Logged when a client attempts cleartext unsigned LDAP queries.",
        important_fields=["ClientIP", "ClientPort", "SASLMechanism"],
        typical_frequency="High",
        common_false_positives=["Benign legacy internal directory lookups"],
        recommended_investigation=[
            "Identify the ClientIP executing cleartext LDAP queries and enforce LDAP signing/channel binding."
        ],
        references=["https://docs.microsoft.com/en-us/troubleshoot/windows-server/identity/enable-ldap-signing-in-windows-server"],
        ossem=OSSEMMapping(
            event_name="ldap_query",
            mapped_fields={
                "ClientIP": "network.source_ip",
            }
        ),
        attack=AttackMapping(
            techniques=["T1087.002", "T1069.002"],
            data_source="Active Directory",
            data_component="Directory Service Query"
        )
    )
}
