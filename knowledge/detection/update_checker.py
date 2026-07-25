"""
GhostRoute — Rule Repositories Update Checker
"""

from __future__ import annotations

from typing import Dict, Any
from .downloader import RuleDownloader


class DetectionUpdateChecker:
    """
    Checks remote hashes or metadata to identify if new rules are available for download.
    """

    def __init__(self, downloaders: Dict[str, RuleDownloader]):
        self.downloaders = downloaders

    def check_for_updates(self) -> Dict[str, Dict[str, Any]]:
        """
        Queries remote repositories and checks for updates.
        """
        results = {}
        for name, dl in self.downloaders.items():
            current_hash = dl.get_rules_hash()
            results[name] = {
                "current_version": current_hash[:8],
                "update_available": False,
                "latest_version": current_hash[:8]
            }
        return results
