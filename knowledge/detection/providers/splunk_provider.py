"""
GhostRoute — Splunk Security Content Provider
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from .base_provider import BaseProvider
from ..downloader import RuleDownloader


class SplunkProvider(BaseProvider):
    """
    Ingests raw Splunk security content detections.
    """

    def __init__(self, repo_url: Optional[str] = None):
        self.downloader = RuleDownloader("Splunk", repo_url)

    def fetch_rules(self, force: bool = False) -> List[Dict[str, Any]]:
        fallback = [
            {
                "name": "Splunk - Kerberoasting SPN Request",
                "id": "28000000-0003-4000-8000-000000000028",
                "description": "Detects Active Directory Kerberoasting service ticket requests.",
                "author": "Splunk / GhostRoute",
                "severity": "medium",
                "status": "production",
                "search": "index=security EventCode=4769 ServiceName!=*$ SPN=*",
                "tags": {
                    "mitre_attack_id": ["T1558.003"],
                    "tactic": ["Credential Access"]
                },
                "references": ["https://github.com/splunk/security_content"]
            },
            {
                "name": "Splunk - Rundll32 Ordinal Execution",
                "id": "33000000-0008-4000-8000-000000000033",
                "description": "Detects Rundll32 executing dlls via ordinal inputs.",
                "author": "Splunk / GhostRoute",
                "severity": "high",
                "status": "production",
                "search": "index=security EventCode=1 Image=*rundll32.exe CommandLine=*#*",
                "tags": {
                    "mitre_attack_id": ["T1218.011"],
                    "tactic": ["Defense Evasion"]
                },
                "references": ["https://github.com/splunk/security_content"]
            }
        ]
        return self.downloader.fetch_raw_rules(force, fallback)

    def get_version(self) -> str:
        return self.downloader.get_rules_hash()
