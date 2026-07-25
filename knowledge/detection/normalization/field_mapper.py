"""
GhostRoute — Log Field Schema Mapper
"""

from __future__ import annotations

from typing import List, Dict, Set


class FieldMapper:
    """
    Standardizes event fields (e.g. mapping sysmon 'Image' or active directory 'TargetUserName' to a canonical schema).
    """

    def __init__(self):
        self.mapping = {
            "image": "process.path",
            "processname": "process.name",
            "process_name": "process.name",
            "parentprocess": "process.parent.name",
            "parent_process": "process.parent.name",
            "parentimage": "process.parent.path",
            "parent_image": "process.parent.path",
            "commandline": "process.command_line",
            "command_line": "process.command_line",
            "parentcommandline": "process.parent.command_line",
            "parent_command_line": "process.parent.command_line",
            "targetusername": "user.name",
            "target_user_name": "user.name",
            "username": "user.name",
            "user_name": "user.name",
            "destinationip": "destination.ip",
            "destination_ip": "destination.ip",
            "sourceip": "source.ip",
            "source_ip": "source.ip",
            "dest_port": "destination.port",
            "src_port": "source.port",
            "eventcode": "event.code",
            "event_code": "event.code",
            "eventid": "event.code",
            "event_id": "event.code",
            "computername": "host.name",
            "hostname": "host.name"
        }

    def map_fields(self, fields: List[str]) -> List[str]:
        res = set()
        for f in fields:
            f_clean = f.strip().lower()
            res.add(self.mapping.get(f_clean, f_clean))
        return list(res)

    def extract_fields_from_logic(self, logic: str) -> List[str]:
        """
        Parses fields from rule query strings or selectors.
        """
        fields = []
        import re
        words = re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_\.]*\b", logic)
        for w in words:
            w_lower = w.lower()
            if w_lower in self.mapping:
                fields.append(self.mapping[w_lower])
        return list(set(fields))
