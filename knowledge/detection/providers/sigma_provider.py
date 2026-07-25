"""
GhostRoute — SigmaHQ Rule Provider
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from .base_provider import BaseProvider
from ..downloader import RuleDownloader


class SigmaProvider(BaseProvider):
    """
    Ingests raw Sigma rules from the public SigmaHQ repository.
    """

    def __init__(self, repo_url: Optional[str] = None):
        self.downloader = RuleDownloader("SigmaHQ", repo_url)

    def fetch_rules(self, force: bool = False) -> List[Dict[str, Any]]:
        fallback = [
            {
                "title": "WinRM Remote Shell Connection",
                "id": "31000000-0006-4000-8000-000000000031",
                "status": "experimental",
                "description": "Detects WinRM remote command execution shell patterns.",
                "author": "SigmaHQ / GhostRoute",
                "tags": ["attack.t1021.006", "attack.lateral_movement"],
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"process_name|contains": "winrs.exe"},
                    "condition": "selection"
                },
                "level": "medium",
                "references": ["https://github.com/SigmaHQ/sigma"]
            },
            {
                "title": "PsExec Service Installation",
                "id": "14000000-0004-4000-8000-000000000014",
                "status": "stable",
                "description": "Detects remote service installation patterns.",
                "author": "SigmaHQ / GhostRoute",
                "tags": ["attack.t1021.002", "attack.lateral_movement"],
                "logsource": {"category": "service_creation", "product": "windows"},
                "detection": {
                    "selection": {"service_name|contains": "PSEXESVC"},
                    "condition": "selection"
                },
                "level": "high",
                "references": ["https://github.com/SigmaHQ/sigma"]
            }
        ]
        return self.downloader.fetch_raw_rules(force, fallback)

    def get_version(self) -> str:
        return self.downloader.get_rules_hash()
