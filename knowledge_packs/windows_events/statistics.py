"""
GhostRoute — Windows Event Statistics Aggregator
==================================================
Compiles counts, distributions, and coverage ratios across Security,
Sysmon, PowerShell, and Defender event repositories.
"""

from __future__ import annotations

from typing import Any, Dict
from knowledge_packs.windows_events.parser.event_dictionary import EventDictionary


class WindowsEventStatistics:
    """
    Compiles detailed metrics and category percentages for Windows event profiles.
    """

    def __init__(self, dictionary: EventDictionary) -> None:
        self.dictionary = dictionary

    def get_statistics(self) -> Dict[str, Any]:
        """Aggregate stats across all registered Windows Event IDs."""
        events = self.dictionary.list_all_events()

        sec_count = 0
        sysmon_count = 0
        ps_count = 0
        def_count = 0
        kerb_count = 0
        ntlm_count = 0
        ldap_count = 0
        ad_count = 0

        attack_techniques = set()
        ossem_fields = set()

        for e in events:
            # Categorize by channel/provider
            prov = e.provider.lower()
            chan = e.channel.lower()

            if "security" in chan:
                sec_count += 1
            if "sysmon" in chan:
                sysmon_count += 1
            if "powershell" in chan:
                ps_count += 1
            if "defender" in chan:
                def_count += 1

            if "kerberos" in prov or "kerberos" in chan:
                kerb_count += 1
            if "ntlm" in prov:
                ntlm_count += 1
            if "ldap" in prov or "ldap" in chan:
                ldap_count += 1
            if "ad" in prov or "directory service" in chan:
                ad_count += 1

            # Accumulate linkages
            if e.attack:
                attack_techniques.update(e.attack.techniques)
            
            ossem_fields.update(e.ossem.mapped_fields.values())

        coverage_rate = (
            (len(attack_techniques) / 42.0) * 100
            if len(attack_techniques) > 0
            else 0.0
        )

        return {
            "total_windows_events": len(events),
            "security_events": sec_count,
            "sysmon_events": sysmon_count,
            "powershell_events": ps_count,
            "defender_events": def_count,
            "kerberos_events": kerb_count,
            "ntlm_events": ntlm_count,
            "ldap_events": ldap_count,
            "ad_events": ad_count,
            "mapped_attack_techniques_count": len(attack_techniques),
            "mapped_attack_techniques": sorted(list(attack_techniques)),
            "mapped_ossem_fields_count": len(ossem_fields),
            "mapped_ossem_fields": sorted(list(ossem_fields)),
            "attack_coverage_rate_pct": round(coverage_rate, 2),
        }
