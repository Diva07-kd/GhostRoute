"""
GhostRoute — Active Directory Object Change Event Dictionary (Event ID 5136)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "5136": WindowsEventMetadata(
        event_id="5136",
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
        category="Directory Service Changes",
        severity="Medium",
        description="A directory service object was modified.",
        trigger_conditions="Logged when an object in Active Directory is created, modified, or moved.",
        important_fields=["ObjectDN", "AttributeLDAPDisplayName", "AttributeValue", "OperationType"],
        typical_frequency="High",
        common_false_positives=["Standard administrative Active Directory sync changes"],
        recommended_investigation=[
            "Inspect ObjectDN for sensitive administrative containers (e.g. Domain Admins, AdminSDHolder).",
            "Identify the CallerSid who modified the AD object."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136"],
        ossem=OSSEMMapping(
            event_name="ad_object_change",
            mapped_fields={
                "ObjectDN": "cloud.resource_id",
            }
        ),
        attack=AttackMapping(
            techniques=["T1098", "T1484"],
            data_source="Active Directory",
            data_component="Directory Service Modification"
        )
    )
}
