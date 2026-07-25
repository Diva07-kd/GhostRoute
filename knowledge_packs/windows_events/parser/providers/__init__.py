"""
GhostRoute — Windows Event Providers Package
"""

from __future__ import annotations

from knowledge_packs.windows_events.parser.providers import (
    ad,
    defender,
    kerberos,
    ldap,
    ntlm,
    powershell,
    security,
    sysmon,
)

PROVIDERS = {
    "security": security.EVENTS,
    "sysmon": sysmon.EVENTS,
    "powershell": powershell.EVENTS,
    "defender": defender.EVENTS,
    "kerberos": kerberos.EVENTS,
    "ntlm": ntlm.EVENTS,
    "ldap": ldap.EVENTS,
    "ad": ad.EVENTS,
}
