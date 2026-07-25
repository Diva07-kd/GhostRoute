"""
GhostRoute — Synthetic Dataset Generator
========================================
Synthesizes deterministic attack paths with ground-truth campaign labels.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, UTC
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class SyntheticGenerator:
    """
    Generates synthetic lateral movement campaigns for pre-training.
    """

    @staticmethod
    def generate_campaign(
        campaign_type: str,
        start_time: datetime,
        src: str,
        dst: str,
    ) -> list[CanonicalEvent]:
        events = []
        curr_time = start_time

        if campaign_type == "kerberoasting":
            # Event 1: Kerberos ticket request
            events.append(
                CanonicalEvent(
                    event_id=str(uuid.uuid4()),
                    timestamp=curr_time,
                    source_type="goad",
                    src_entity=src,
                    dst_entity="DC-01",
                    event_type=EventType.kerberos_auth,
                    extra={"service_name": "MSSQLSvc", "username": "compromised_user"},
                    technique_label="T1558.003",
                )
            )
            # Event 2: Logon onto MSSQL target host
            curr_time += timedelta(seconds=30)
            events.append(
                CanonicalEvent(
                    event_id=str(uuid.uuid4()),
                    timestamp=curr_time,
                    source_type="goad",
                    src_entity=src,
                    dst_entity=dst,
                    event_type=EventType.logon,
                    extra={"logon_type": 3},
                    technique_label="T1558.003",
                )
            )

        else:  # pass-the-hash
            events.append(
                CanonicalEvent(
                    event_id=str(uuid.uuid4()),
                    timestamp=curr_time,
                    source_type="goad",
                    src_entity=src,
                    dst_entity=dst,
                    event_type=EventType.logon,
                    extra={"logon_type": 9, "username": "administrator"},
                    technique_label="T1550.002",
                )
            )

        return events
