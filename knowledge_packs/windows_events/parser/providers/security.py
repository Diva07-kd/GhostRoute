"""
GhostRoute — Windows Security Event Auditing Dictionary (Event IDs 4624, 4625, 4688, 1102, 7045)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "4624": WindowsEventMetadata(
        event_id="4624",
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
        category="Logon/Logoff",
        severity="Low",
        description="An account was successfully logged on.",
        trigger_conditions="Logged whenever a user successfully authenticates on a local machine, domain controller, or remote service.",
        important_fields=["TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "IpPort"],
        typical_frequency="High",
        common_false_positives=["System service logons", "Standard user domain logins"],
        recommended_investigation=[
            "Check LogonType. LogonType 3 represents network logins; verify source IP address.",
            "Verify if TargetUserName has administrative access.",
            "Check if logon timestamp corresponds to off-hours."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624"],
        ossem=OSSEMMapping(
            event_name="logon",
            mapped_fields={
                "TargetUserName": "user.name",
                "TargetDomainName": "user.domain",
                "LogonType": "auth.logon_type",
                "IpAddress": "network.source_ip",
            }
        ),
        attack=AttackMapping(
            techniques=["T1078", "T1021"],
            data_source="Logon Session",
            data_component="Logon Session Creation"
        )
    ),
    "4625": WindowsEventMetadata(
        event_id="4625",
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
        category="Logon/Logoff",
        severity="Medium",
        description="An account failed to log on.",
        trigger_conditions="Logged when an authentication attempt fails.",
        important_fields=["TargetUserName", "TargetDomainName", "SubStatus", "IpAddress"],
        typical_frequency="Medium",
        common_false_positives=["Expired user passwords", "Typo in username"],
        recommended_investigation=[
            "Check for password spraying or brute force patterns (multiple failures from same IP).",
            "Verify if the account exists in Active Directory."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625"],
        ossem=OSSEMMapping(
            event_name="failed_logon",
            mapped_fields={
                "TargetUserName": "user.name",
                "TargetDomainName": "user.domain",
                "SubStatus": "auth.failure_reason",
                "IpAddress": "network.source_ip",
            }
        ),
        attack=AttackMapping(
            techniques=["T1110"],
            data_source="Logon Session",
            data_component="Logon Session Metadata"
        )
    ),
    "4688": WindowsEventMetadata(
        event_id="4688",
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
        category="Detailed Tracking",
        severity="Low",
        description="A new process has been created.",
        trigger_conditions="Logged when a new process starts. Command-line auditing must be enabled.",
        important_fields=["NewProcessName", "ParentProcessName", "CommandLine", "ProcessId"],
        typical_frequency="High",
        common_false_positives=["Benign operating system process starts", "Installed applications launching updates"],
        recommended_investigation=[
            "Inspect the CommandLine for obfuscated strings, base64 data, or LOLBin execution.",
            "Verify ParentProcessName is typical (e.g. explorer.exe or services.exe)."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688"],
        ossem=OSSEMMapping(
            event_name="process_creation",
            mapped_fields={
                "NewProcessName": "process.path",
                "ParentProcessName": "process.parent_path",
                "CommandLine": "process.command_line",
                "ProcessId": "process.id",
            }
        ),
        attack=AttackMapping(
            techniques=["T1059", "T1204"],
            data_source="Process",
            data_component="Process Creation"
        )
    ),
    "1102": WindowsEventMetadata(
        event_id="1102",
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
        category="System",
        severity="High",
        description="The audit log was cleared.",
        trigger_conditions="Logged when the Windows Security log is cleared.",
        important_fields=["SubjectUserName", "SubjectUserSid"],
        typical_frequency="Low",
        common_false_positives=["System backup scripts clearing logs"],
        recommended_investigation=[
            "Identify the SubjectUserName who cleared the log; this is highly suspicious.",
            "Inspect subsequent events for persistence mechanisms."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102"],
        ossem=OSSEMMapping(
            event_name="log_cleared",
            mapped_fields={
                "SubjectUserName": "user.name",
            }
        ),
        attack=AttackMapping(
            techniques=["T1070.001"],
            data_source="Windows Event Log",
            data_component="Log Disabling"
        )
    ),
    "7045": WindowsEventMetadata(
        event_id="7045",
        provider="Service Control Manager",
        channel="System",
        category="System",
        severity="Medium",
        description="A service was installed in the system.",
        trigger_conditions="Logged when a new system service driver is created/installed.",
        important_fields=["ServiceName", "ServiceFileName", "ServiceType"],
        typical_frequency="Low",
        common_false_positives=["Installation of benign software packages"],
        recommended_investigation=[
            "Inspect the ServiceFileName executable path for temporary folders or random names.",
            "Verify if this service corresponds to standard administrator installations."
        ],
        references=["https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-7045"],
        ossem=OSSEMMapping(
            event_name="service_creation",
            mapped_fields={
                "ServiceName": "service.name",
                "ServiceFileName": "service.image_path",
            }
        ),
        attack=AttackMapping(
            techniques=["T1543.003", "T1569.002"],
            data_source="Service",
            data_component="Service Creation"
        )
    )
}
