"""
GhostRoute — IOC Normalization Engine
=======================================
Standardizes raw IOC values and auto-detects types using regex patterns.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, UTC
from typing import Any, Dict, List, Optional
from threat_intelligence.models import ThreatIndicator


class IOCNormalizer:
    """
    Auto-detects, validates, and cleans raw indicators of compromise.
    """

    # Regular Expressions for auto-detection
    IPV4_RE = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
    IPV6_RE = re.compile(r"^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$")
    EMAIL_RE = re.compile(r"^[^@]+@[^@]+\.[^@]+$")
    ASN_RE = re.compile(r"^AS\d+$", re.IGNORECASE)
    CIDR_RE = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}/\d+$")
    URL_RE = re.compile(r"^https?://", re.IGNORECASE)
    DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

    def detect_type(self, value: str) -> str:
        """Auto-detect the IOC classification type based on string characteristics."""
        val = value.strip()
        
        # Hash detection
        if len(val) == 32 and all(c in "0123456789abcdefABCDEF" for c in val):
            return "MD5"
        elif len(val) == 40 and all(c in "0123456789abcdefABCDEF" for c in val):
            return "SHA1"
        elif len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val):
            return "SHA256"

        # Regex detections
        if self.IPV4_RE.match(val):
            return "IPv4"
        if ":" in val and not val.startswith("\\") and all(c in "0123456789abcdefABCDEF:" for c in val):
            return "IPv6"

        if self.CIDR_RE.match(val):
            return "CIDR"
        if self.ASN_RE.match(val):
            return "ASN"
        if self.EMAIL_RE.match(val):
            return "Email"
        if self.URL_RE.match(val):
            return "URL"
        
        # Distinguish Hostname vs Domain vs Mutex/Registry/Process
        if "\\" in val or val.startswith("HKLM\\") or val.startswith("HKCU\\"):
            return "Registry Key"
        if val.endswith(".exe") or val.endswith(".dll") or val.endswith(".sys"):
            return "Process"
        if "svc" in val.lower() or val.endswith("_service"):
            return "Service"
        if val.startswith("mut-") or val.lower().startswith("mutex"):
            return "Mutex"

        if self.DOMAIN_RE.match(val):
            # If domain but no dot or is simple hostname
            return "Domain"
        
        # Fallback classifications
        if val.isalnum() and len(val) > 10:
            return "Certificate"
        
        return "Hostname"

    def normalize_value(self, value: str, ioc_type: str) -> str:
        """Standardize the case and format of an IOC value based on type."""
        val = value.strip()
        t = ioc_type.upper()
        if t in ("MD5", "SHA1", "SHA256", "DOMAIN", "EMAIL", "HOSTNAME", "ASN"):
            return val.lower()
        if t == "URL":
            # Strip trailing slash if present at root domain level
            return val
        return val

    def create_indicator(
        self,
        value: str,
        ioc_type: Optional[str] = None,
        confidence: float = 50.0,
        risk_score: float = 0.0,
        source_providers: Optional[List[str]] = None,
        first_seen: Optional[str] = None,
        last_seen: Optional[str] = None,
        tags: Optional[List[str]] = None,
        related_techniques: Optional[List[str]] = None,
        related_malware: Optional[List[str]] = None,
        related_actors: Optional[List[str]] = None,
        related_campaigns: Optional[List[str]] = None,
        original_id: Optional[str] = None,
        feed_version: Optional[str] = None,
        license_terms: Optional[str] = None,
    ) -> ThreatIndicator:
        """Build a validated, canonical ThreatIndicator instance."""
        detected = ioc_type or self.detect_type(value)
        clean_val = self.normalize_value(value, detected)
        
        # Generate stable UUID based on the type and normalized value to prevent duplicate identities
        namespace = uuid.uuid5(uuid.NAMESPACE_DNS, f"{detected}:{clean_val}")
        stix_id = f"indicator--{namespace}"

        now = datetime.now(UTC).isoformat()
        
        return ThreatIndicator(
            id=stix_id,
            ioc_type=detected,
            ioc_value=clean_val,
            confidence=confidence,
            risk_score=risk_score,
            source_providers=source_providers or [],
            first_seen=first_seen or now,
            last_seen=last_seen or now,
            last_updated=now,
            tags=tags or [],
            original_id=original_id,
            feed_version=feed_version,
            retrieved_time=now,
            license=license_terms,
            related_techniques=related_techniques or [],
            related_malware=related_malware or [],
            related_actors=related_actors or [],
            related_campaigns=related_campaigns or [],
        )
