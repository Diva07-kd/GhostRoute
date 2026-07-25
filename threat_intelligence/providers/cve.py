"""
GhostRoute — CVE/NVD Provider Adapter
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class CVEProvider(ThreatIntelProvider):
    """
    CVE lookup provider representing NVD, EPSS, and CVSS datasets.
    """

    @property
    def name(self) -> str:
        return "cve"

    def lookup_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        clean_cve = cve_id.strip().upper()
        # Seeded vulnerability profiles
        vuln_db = {
            "CVE-2021-44228": {
                "cve_id": "CVE-2021-44228",
                "cvss": 10.0,
                "epss": 0.97,
                "cisa_kev": True,
                "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints.",
                "publish_time": "2021-12-10T00:00:00Z"
            },
            "CVE-2020-1472": {
                "cve_id": "CVE-2020-1472",
                "cvss": 10.0,
                "epss": 0.85,
                "cisa_kev": True,
                "description": "Microsoft Windows Netlogon elevation of privilege vulnerability (ZeroLogon).",
                "publish_time": "2020-08-11T00:00:00Z"
            },
            "CVE-2021-34473": {
                "cve_id": "CVE-2021-34473",
                "cvss": 9.8,
                "epss": 0.92,
                "cisa_kev": True,
                "description": "Microsoft Exchange Server Remote Code Execution vulnerability (ProxyShell).",
                "publish_time": "2021-07-13T00:00:00Z"
            }
        }
        return vuln_db.get(clean_cve)
