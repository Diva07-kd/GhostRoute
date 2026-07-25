"""
GhostRoute — Windows Defender Event Dictionary (Event ID 1116)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "1116": WindowsEventMetadata(
        event_id="1116",
        provider="Windows Defender",
        channel="Microsoft-Windows-Windows Defender/Operational",
        category="Malware Protection",
        severity="High",
        description="Defender detected malware or potentially unwanted software.",
        trigger_conditions="Logged when Microsoft Defender Antivirus detects malware.",
        important_fields=["ThreatName", "Path", "SeverityID"],
        typical_frequency="Low",
        common_false_positives=["IT test tools or simulated malware test strings (EICAR)"],
        recommended_investigation=[
            "Verify the file path and threat name details.",
            "Confirm if the threat was successfully quarantined or deleted."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/microsoft-defender-antivirus/troubleshoot-microsoft-defender-antivirus"],
        ossem=OSSEMMapping(
            event_name="malware_detection",
            mapped_fields={
                "ThreatName": "event_name",
                "Path": "file.path",
            }
        ),
        attack=AttackMapping(
            techniques=["T1204.002"],
            data_source="Malware",
            data_component="Malware Metadata"
        )
    )
}
