"""
GhostRoute — Elastic Detection Rule Provider
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from .base_provider import BaseProvider
from ..downloader import RuleDownloader


class ElasticProvider(BaseProvider):
    """
    Ingests raw Elastic Endpoint detection rules.
    """

    def __init__(self, repo_url: Optional[str] = None):
        self.downloader = RuleDownloader("Elastic", repo_url)

    def fetch_rules(self, force: bool = False) -> List[Dict[str, Any]]:
        fallback = [
            {
                "rule": {
                    "name": "Elastic - WMI Process Spawning Remote Payload",
                    "id": "27000000-0002-4000-8000-000000000027",
                    "description": "Detects Wmic process spawning remote commands or scripts.",
                    "author": ["Elastic", "GhostRoute"],
                    "severity": "high",
                    "status": "experimental",
                    "query": "process where parent.name == \"wmiprvse.exe\" and process.name == \"powershell.exe\"",
                    "tags": ["Elastic", "attack.t1047", "attack.execution"],
                    "references": ["https://github.com/elastic/detection-rules"]
                }
            },
            {
                "rule": {
                    "name": "Elastic - BITSAdmin Job Creation",
                    "id": "32000000-0007-4000-8000-000000000032",
                    "description": "Detects BITSAdmin downloading remote payloads.",
                    "author": ["Elastic", "GhostRoute"],
                    "severity": "medium",
                    "status": "stable",
                    "query": "process where process.name == \"bitsadmin.exe\" and process.args == \"/transfer\"",
                    "tags": ["Elastic", "attack.t1197", "attack.defense_evasion"],
                    "references": ["https://github.com/elastic/detection-rules"]
                }
            }
        ]
        return self.downloader.fetch_raw_rules(force, fallback)

    def get_version(self) -> str:
        return self.downloader.get_rules_hash()
