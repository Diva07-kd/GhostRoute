"""
GhostRoute — MITRE ATT&CK STIX Update Checker
"""

from __future__ import annotations

import urllib.request
import json
import structlog
from typing import Dict, Any, Optional

log = structlog.get_logger(__name__)


class ATTACKUpdateChecker:
    """
    Checks remote MITRE repos to discover if a newer release version is available.
    """

    def __init__(self, current_version: str, stix_url: Optional[str] = None):
        self.current_version = current_version
        self.stix_url = stix_url or "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    def check_for_updates(self) -> Dict[str, Any]:
        """
        Fetches the remote STIX headers/metadata to check if version is higher.
        """
        log.info("checking_for_remote_mitre_attack_updates", current_version=self.current_version)
        try:
            # For efficiency, we perform a partial range request or read a small chunk, 
            # but since raw github content doesn't support range query cleanly, we read the start.
            req = urllib.request.Request(self.stix_url, headers={"User-Agent": "GhostRoute-Agent/1.0"})
            with urllib.request.urlopen(req, timeout=5) as response:
                # Read first 16KB to look for the matrix version object
                head_data = response.read(16384).decode("utf-8", errors="ignore")
                
            # Quick regex-like lookup for version in the JSON header
            # E.g., "x_mitre_version": "15.1"
            import re
            match = re.search(r'"x_mitre_version"\s*:\s*"([^"]+)"', head_data)
            if match:
                remote_version = match.group(1)
                is_newer = self._compare_versions(remote_version, self.current_version)
                return {
                    "update_available": is_newer,
                    "current_version": self.current_version,
                    "remote_version": remote_version,
                    "status": "success"
                }
                
            return {
                "update_available": False,
                "current_version": self.current_version,
                "remote_version": self.current_version,
                "status": "version_not_found"
            }
        except Exception as e:
            log.warn("failed_checking_mitre_attack_updates_offline_mode", error=str(e))
            return {
                "update_available": False,
                "current_version": self.current_version,
                "remote_version": self.current_version,
                "status": "offline"
            }

    def _compare_versions(self, version_a: str, version_b: str) -> bool:
        """
        Returns True if version_a > version_b using float conversion.
        """
        try:
            return float(version_a) > float(version_b)
        except ValueError:
            return version_a > version_b
