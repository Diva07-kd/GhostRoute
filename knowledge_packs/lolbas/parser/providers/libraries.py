"""
GhostRoute — LOLBAS Libraries Dictionary (setupapi.dll)
"""

from __future__ import annotations

from knowledge_packs.lolbas.models import (
    AttackMapping,
    LolbasCommandExample,
    LolbasEntry,
    OSSEMMapping,
    WindowsEventMapping,
)

ENTRIES = {
    "setupapi.dll": LolbasEntry(
        name="setupapi.dll",
        display_name="Setup API DLL Library",
        aliases=["setupapi"],
        executable_path="C:\\Windows\\System32\\setupapi.dll",
        type="library",
        supported_platforms=["Windows 10", "Windows 11"],
        description="Windows Setup API library. Abused to load custom DLLs via specific setup utility commands.",
        categories=["System Libraries"],
        capabilities=["Execution"],
        commands=[
            LolbasCommandExample(
                command="rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 C:\\temp\\evil.inf",
                description="Load and execute commands specified in an INF file section."
            )
        ],
        common_abuse_patterns=[
            "Abusing setupapi INF installations to trigger payload loads."
        ],
        detection_notes=[
            "Monitor rundll32 process creations executing setupapi.dll,InstallHinfSection."
        ],
        references=["https://lolbas-project.github.io/lolbas/Libraries/Setupapi/"],
        windows_events=[
            WindowsEventMapping(event_ids=["4688", "1"], description="Rundll32 command lines loading setupapi")
        ],
        ossem=OSSEMMapping(
            mapped_fields={
                "CommandLine": "process.command_line",
            }
        ),
        attack=AttackMapping(
            techniques=["T1218.011"],
            tactics=["Defense Evasion"],
            data_source="Process",
            data_component="Process Creation"
        )
    )
}
