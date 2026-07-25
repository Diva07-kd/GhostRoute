"""
GhostRoute — Microsoft Sentinel Provider
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from .base_provider import BaseProvider
from ..downloader import RuleDownloader


class SentinelProvider(BaseProvider):
    """
    Ingests raw Microsoft Sentinel analytic templates.
    """

    def __init__(self, repo_url: Optional[str] = None):
        self.downloader = RuleDownloader("Sentinel", repo_url)

    def fetch_rules(self, force: bool = False) -> List[Dict[str, Any]]:
        fallback = [
            {
                "id": "26000000-0001-4000-8000-000000000026",
                "name": "Sentinel - Impossible Travel Detection",
                "description": "Detects impossible travel login conditions across geo regions.",
                "severity": "medium",
                "status": "stable",
                "query": "SigninLogs | where ResultType == 0 | summarize by UserPrincipalName, Location",
                "tactics": ["Initial Access"],
                "relevantTechniques": ["T1078"],
                "author": "Microsoft / GhostRoute",
                "references": ["https://github.com/Azure/Azure-Sentinel"]
            },
            {
                "id": "30000000-0005-4000-8000-000000000030",
                "name": "Sentinel - Remote Service Creation",
                "description": "Detects remote service creations using Admin shares.",
                "severity": "high",
                "status": "stable",
                "query": "SecurityEvent | where EventID == 7045 | where ServiceName == \"PSEXESVC\"",
                "tactics": ["Lateral Movement"],
                "relevantTechniques": ["T1021.002"],
                "author": "Microsoft / GhostRoute",
                "references": ["https://github.com/Azure/Azure-Sentinel"]
            }
        ]
        return self.downloader.fetch_raw_rules(force, fallback)

    def get_version(self) -> str:
        return self.downloader.get_rules_hash()
