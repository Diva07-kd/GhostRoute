"""
GhostRoute — Windows Sysmon Event Dictionary (Event IDs 1, 3, 10, 11, 12, 13)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "1": WindowsEventMetadata(
        event_id="1",
        provider="Sysmon",
        channel="Microsoft-Windows-Sysmon/Operational",
        category="Process Creation",
        severity="Low",
        description="Process creation.",
        trigger_conditions="Logged when a new process is executed, providing detailed GUIDs, hashes, and command line metadata.",
        important_fields=["Image", "CommandLine", "ParentImage", "ProcessId", "Hashes"],
        typical_frequency="High",
        common_false_positives=["Standard OS process launches"],
        recommended_investigation=[
            "Verify process Hashes against threat intelligence feeds.",
            "Analyze parent-child relationship links."
        ],
        references=["https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon"],
        ossem=OSSEMMapping(
            event_name="process_creation",
            mapped_fields={
                "Image": "process.path",
                "CommandLine": "process.command_line",
                "ParentImage": "process.parent_path",
                "ProcessId": "process.id",
            }
        ),
        attack=AttackMapping(
            techniques=["T1059", "T1204"],
            data_source="Process",
            data_component="Process Creation"
        )
    ),
    "3": WindowsEventMetadata(
        event_id="3",
        provider="Sysmon",
        channel="Microsoft-Windows-Sysmon/Operational",
        category="Network Connection",
        severity="Low",
        description="Network connection.",
        trigger_conditions="Logged when a network socket connection is established.",
        important_fields=["SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Image"],
        typical_frequency="High",
        common_false_positives=["Web browsers connecting to standard websites", "Domain controller replication syncs"],
        recommended_investigation=[
            "Check the originating process executable Image.",
            "Verify if destination IP corresponds to known threat actors."
        ],
        references=["https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon"],
        ossem=OSSEMMapping(
            event_name="network_connection",
            mapped_fields={
                "SourceIp": "network.source_ip",
                "SourcePort": "network.source_port",
                "DestinationIp": "network.dest_ip",
                "DestinationPort": "network.dest_port",
            }
        ),
        attack=AttackMapping(
            techniques=["T1071", "T1095"],
            data_source="Network Traffic",
            data_component="Network Connection"
        )
    ),
    "10": WindowsEventMetadata(
        event_id="10",
        provider="Sysmon",
        channel="Microsoft-Windows-Sysmon/Operational",
        category="Process Access",
        severity="Medium",
        description="ProcessAccess (LSASS read handle).",
        trigger_conditions="Logged when a process opens a handle to another process, often indicating memory dumping.",
        important_fields=["SourceImage", "TargetImage", "GrantedAccess", "CallTrace"],
        typical_frequency="Medium",
        common_false_positives=["Antivirus programs scanning process memory"],
        recommended_investigation=[
            "Check if TargetImage is lsass.exe and source is an untrusted binary like mimikatz.exe."
        ],
        references=["https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon"],
        ossem=OSSEMMapping(
            event_name="process_access",
            mapped_fields={
                "SourceImage": "process.path",
                "TargetImage": "process.parent_path",
            }
        ),
        attack=AttackMapping(
            techniques=["T1003.001"],
            data_source="Process",
            data_component="Process Access"
        )
    )
}
