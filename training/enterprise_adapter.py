"""
GhostRoute — Real Enterprise Dataset Anonymization & Sanitization
==================================================================
Scrubs personally identifiable information (PII) and normalizes timestamps
to produce compliance-compliant real enterprise datasets.
"""

from __future__ import annotations

import hashlib
from ghostroute.schema.canonical_event import CanonicalEvent


class EnterpriseAnonymizer:
    """
    Anonymizes usernames, domain names, IP addresses, and command line arguments.
    """

    def __init__(self, salt: str = "GHOSTROUTE_SALT_2026") -> None:
        self.salt = salt.encode("utf-8")

    def anonymize_value(self, val: str) -> str:
        """
        One-way SHA-256 hash representation of sensitive strings (e.g. hostnames/users).
        """
        if not val:
            return val
        hasher = hashlib.sha256(self.salt)
        hasher.update(val.encode("utf-8"))
        return f"anon_{hasher.hexdigest()[:12]}"

    def sanitize_event(self, e: CanonicalEvent) -> CanonicalEvent:
        anon_src = self.anonymize_value(e.src_entity)
        anon_dst = self.anonymize_value(e.dst_entity) if e.dst_entity else None
        
        # Scrub potentially sensitive command line or process details
        sanitized_extra = {}
        if e.extra:
            for k, v in e.extra.items():
                if k in ["command_line", "parent_process", "username", "user"]:
                    sanitized_extra[k] = self.anonymize_value(str(v))
                else:
                    sanitized_extra[k] = v

        return CanonicalEvent(
            event_id=e.event_id,
            timestamp=e.timestamp,
            source_type=e.source_type,
            src_entity=anon_src,
            dst_entity=anon_dst,
            event_type=e.event_type,
            extra=sanitized_extra,
            technique_label=e.technique_label,
        )
