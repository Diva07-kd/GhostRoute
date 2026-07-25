"""
GhostRoute — Abstract Base Class for Threat Intelligence Providers
=====================================================================
Defines the standard lookup contracts for IPs, hashes, domains, URLs, etc.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore


class ThreatIntelProvider(ABC):
    """
    Abstract Base Class for modular Threat Intelligence adapters.
    Provides standard method signatures for specific IOC types.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

    @property
    @abstractmethod
    def name(self) -> str:
        """Return the unique provider name slug (e.g. 'virustotal')."""
        pass

    def lookup_ip(self, ip_address: str) -> Optional[ReputationScore]:
        """Lookup reputation of an IPv4 or IPv6 address."""
        return None

    def lookup_hash(self, hash_value: str) -> Optional[ReputationScore]:
        """Lookup reputation of MD5, SHA1, or SHA256 file hashes."""
        return None

    def lookup_domain(self, domain: str) -> Optional[ReputationScore]:
        """Lookup reputation of a domain."""
        return None

    def lookup_url(self, url: str) -> Optional[ReputationScore]:
        """Lookup reputation of a URL."""
        return None

    def lookup_email(self, email: str) -> Optional[ReputationScore]:
        """Lookup reputation of an email address."""
        return None

    def lookup_certificate(self, thumbprint: str) -> Optional[ReputationScore]:
        """Lookup reputation of a certificate hash."""
        return None
