"""
GhostRoute — Windows PowerShell Event Dictionary (Event IDs 4104, 4103)
"""

from __future__ import annotations

from knowledge_packs.windows_events.models import AttackMapping, OSSEMMapping, WindowsEventMetadata

EVENTS = {
    "4104": WindowsEventMetadata(
        event_id="4104",
        provider="PowerShell",
        channel="Microsoft-Windows-PowerShell/Operational",
        category="Execute a Pipeline",
        severity="Medium",
        description="PowerShell Script Block Logging.",
        trigger_conditions="Logged when script block contents are evaluated and executed.",
        important_fields=["ScriptBlockText", "Path"],
        typical_frequency="High",
        common_false_positives=["Administrative PowerShell script executions"],
        recommended_investigation=[
            "Inspect ScriptBlockText for obfustated command expressions (e.g. base64 decoding, web downloads)."
        ],
        references=["https://docs.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows"],
        ossem=OSSEMMapping(
            event_name="powershell_execution",
            mapped_fields={
                "ScriptBlockText": "process.command_line",
            }
        ),
        attack=AttackMapping(
            techniques=["T1059.001"],
            data_source="Command",
            data_component="Command Execution"
        )
    )
}
