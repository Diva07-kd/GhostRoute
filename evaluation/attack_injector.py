"""
GhostRoute — Attack Vector Injector
===================================
Simulates and injects chronologically consistent lateral movement chains into events streams.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, UTC
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class AttackInjector:
    """
    Generates sequences of related events representing lateral movements and exfiltration.
    """

    @staticmethod
    def generate_rdp_path(start_time: datetime, entry_host: str, target_dc: str) -> list[CanonicalEvent]:
        """
        Attack vector: Logon via RDP -> credential dump -> lateral movement to DC.
        """
        events = []
        curr_time = start_time

        # 1. RDP Logon on entry host
        events.append(
            CanonicalEvent(
                event_id=str(uuid.uuid4()),
                timestamp=curr_time,
                source_type="goad",
                src_entity="attacker-pc",
                dst_entity=entry_host,
                event_type=EventType.logon,
                extra={"logon_type": 10, "username": "adm_compromised"},
            )
        )

        # 2. LSASS process access on entry host (Credential dumping)
        curr_time += timedelta(seconds=45)
        events.append(
            CanonicalEvent(
                event_id=str(uuid.uuid4()),
                timestamp=curr_time,
                source_type="goad",
                src_entity=entry_host,
                event_type=EventType.process_create,
                extra={"command_line": "mimikatz.exe sekurlsa::logonpasswords"},
            )
        )

        # 3. Lateral movement logon onto DC
        curr_time += timedelta(seconds=90)
        events.append(
            CanonicalEvent(
                event_id=str(uuid.uuid4()),
                timestamp=curr_time,
                source_type="goad",
                src_entity=entry_host,
                dst_entity=target_dc,
                event_type=EventType.logon,
                extra={"logon_type": 3, "username": "administrator"},
            )
        )

        # 4. PsExec remote execution on DC
        curr_time += timedelta(seconds=30)
        events.append(
            CanonicalEvent(
                event_id=str(uuid.uuid4()),
                timestamp=curr_time,
                source_type="goad",
                src_entity=target_dc,
                event_type=EventType.service_install,
                extra={"command_line": "psexecsvc.exe -d cmd.exe"},
            )
        )

        return events
