"""
GhostRoute — Threat Intelligence Enrichment Engine
=====================================================
Orchestrates entity lookups across registries, caches, providers, and fusion logic.
"""

from __future__ import annotations

import structlog
from typing import Any, Dict, List, Optional
from threat_intelligence.models import ThreatIntelRecord, ReputationScore
from threat_intelligence.provider_registry import ProviderRegistry
from threat_intelligence.cache.ioc_cache import IOCCache
from threat_intelligence.cache.provider_cache import ProviderCache
from threat_intelligence.ioc_normalizer import IOCNormalizer
from threat_intelligence.fusion_engine import FusionEngine
from threat_intelligence.providers import register_all_providers

log = structlog.get_logger(__name__)


class EnrichmentEngine:
    """
    Main CTI workflow orchestrator querying caches and threat providers.
    """

    def __init__(
        self,
        registry: Optional[ProviderRegistry] = None,
        ioc_cache: Optional[IOCCache] = None,
        provider_cache: Optional[ProviderCache] = None,
    ) -> None:
        self.registry = registry or ProviderRegistry()
        if not registry:
            register_all_providers(self.registry)

        self.ioc_cache = ioc_cache or IOCCache()
        self.provider_cache = provider_cache or ProviderCache()
        self.normalizer = IOCNormalizer()
        self.fusion_engine = FusionEngine()

    def enrich_entity(self, value: str, ioc_type: Optional[str] = None) -> Optional[ThreatIntelRecord]:
        """Query caching layer and CTI providers to construct a fused intelligence profile."""
        detected_type = ioc_type or self.normalizer.detect_type(value)
        clean_val = self.normalizer.normalize_value(value, detected_type)

        # 1. Check IOC Cache
        cached_record = self.ioc_cache.get(clean_val)
        if cached_record:
            log.debug("ioc_cache_hit", ioc=clean_val, type=detected_type)
            return cached_record

        # 2. Query all matching providers
        reputations: List[ReputationScore] = []
        providers = self.registry.list_providers()

        for provider in providers:
            # Check individual provider cache
            score = self.provider_cache.get(provider.name, clean_val)
            if score:
                reputations.append(score)
                continue

            # Query provider
            try:
                score = None
                t = detected_type.upper()
                if t in ("IP", "IPV4", "IPV6", "CIDR"):
                    score = provider.lookup_ip(clean_val)
                elif t in ("HASH", "MD5", "SHA1", "SHA256"):
                    score = provider.lookup_hash(clean_val)
                elif t in ("DOMAIN", "HOSTNAME"):
                    score = provider.lookup_domain(clean_val)
                elif t == "URL":
                    score = provider.lookup_url(clean_val)
                elif t == "EMAIL":
                    score = provider.lookup_email(clean_val)
                elif t == "CERTIFICATE":
                    score = provider.lookup_certificate(clean_val)
                
                # Check for custom lookups (like CVEs or ATT&CK techniques)
                elif t == "CVE" and hasattr(provider, "lookup_cve"):
                    score = provider.lookup_cve(clean_val)
                elif t == "TECHNIQUE" and hasattr(provider, "lookup_technique"):
                    score = provider.lookup_technique(clean_val)

                if score:
                    # Save to provider cache
                    self.provider_cache.set(provider.name, clean_val, score)
                    reputations.append(score)
            except Exception as exc:
                log.error("provider_lookup_failed", provider=provider.name, value=clean_val, error=str(exc))

        # 3. Fuse reputations if found
        if reputations:
            record = self.fusion_engine.fuse_records(clean_val, detected_type, reputations)
            self.ioc_cache.set(clean_val, record)
            return record

        return None

    def enrich_alert(self, alert: Dict[str, Any], kb: Any) -> Dict[str, Any]:
        """
        Extract observables from the alert, correlate them via ThreatCorrelator,
        and append the ThreatBundle metadata back to the alert.
        """
        observables = []
        
        # Extract from typical alert keys
        for key in ("src_ip", "dst_ip", "source_ip", "destination_ip", "domain", "url", "hash", "file_hash", "md5", "sha256", "cve"):
            val = alert.get(key)
            if val:
                observables.append(str(val))
                
        # Also check nested dicts
        extra = alert.get("extra", {})
        if isinstance(extra, dict):
            for key in ("Image", "CommandLine", "ParentImage", "IpAddress", "DestinationIp", "SourceIp", "Query"):
                val = extra.get(key)
                if val:
                    observables.append(str(val))
                    
        from threat_intelligence.correlation_engine import ThreatCorrelator
        correlator = ThreatCorrelator(kb)
        bundle = correlator.correlate_event(observables, detection_confidence=alert.get("confidence", 80.0))
        
        # Enrich alert inplace
        alert["threat_intelligence"] = {
            "overall_risk": bundle.overall_risk,
            "risk_score": bundle.risk_score,
            "matching_feeds_count": bundle.matching_feeds_count,
            "indicators": [i.model_dump() for i in bundle.indicators],
            "actors": [a.model_dump() for a in bundle.actors],
            "campaigns": [c.model_dump() for c in bundle.campaigns],
            "malware": [m.model_dump() for m in bundle.malware],
            "cves": bundle.cves,
            "capecs": bundle.capecs
        }
        return alert

