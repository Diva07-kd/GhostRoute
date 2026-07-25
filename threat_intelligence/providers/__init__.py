"""
GhostRoute — Threat Intelligence Providers Module
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from threat_intelligence.provider_registry import ProviderRegistry

from threat_intelligence.providers.base import ThreatIntelProvider
from threat_intelligence.providers.abuseipdb import AbuseIPDBProvider
from threat_intelligence.providers.virustotal import VirusTotalProvider
from threat_intelligence.providers.alienvault_otx import AlienVaultOTXProvider
from threat_intelligence.providers.urlhaus import URLHausProvider
from threat_intelligence.providers.malwarebazaar import MalwareBazaarProvider
from threat_intelligence.providers.cisa_kev import CISAKEVProvider
from threat_intelligence.providers.mitre_attack import MitreAttackProvider
from threat_intelligence.providers.whois import WhoisProvider
from threat_intelligence.providers.geoip import GeoIPProvider
from threat_intelligence.providers.passivedns import PassiveDnsProvider
from threat_intelligence.providers.threatfox import ThreatFoxProvider
from threat_intelligence.providers.misp import MISPProvider
from threat_intelligence.providers.capec import CAPECProvider
from threat_intelligence.providers.cve import CVEProvider


def register_all_providers(registry: ProviderRegistry) -> None:
    """Register all available CTI provider adapters into the registry."""
    registry.register(AbuseIPDBProvider())
    registry.register(VirusTotalProvider())
    registry.register(AlienVaultOTXProvider())
    registry.register(URLHausProvider())
    registry.register(MalwareBazaarProvider())
    registry.register(CISAKEVProvider())
    registry.register(MitreAttackProvider())
    registry.register(WhoisProvider())
    registry.register(GeoIPProvider())
    registry.register(PassiveDnsProvider())
    registry.register(ThreatFoxProvider())
    registry.register(MISPProvider())
    registry.register(CAPECProvider())
    registry.register(CVEProvider())

