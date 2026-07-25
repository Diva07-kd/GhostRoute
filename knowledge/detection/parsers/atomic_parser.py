"""
GhostRoute — Atomic Red Team Parser
"""

from __future__ import annotations

from typing import Dict, Any


class AtomicParser:
    """
    Parses Atomic Red Team YAML test definitions.
    """

    def parse(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        tech = raw.get("attack_technique", "")
        tests = raw.get("atomic_tests", [])
        
        commands = []
        platforms = []
        for t in tests:
            platforms.extend(t.get("supported_platforms", []))
            exec_data = t.get("executor", {})
            cmd = exec_data.get("command", "")
            if cmd:
                commands.append(cmd)
                
        logic = "; ".join(commands)
        tag_list = ["Atomic", f"attack.{tech.lower()}"]

        return {
            "id": raw.get("id", ""),
            "title": raw.get("display_name", ""),
            "description": f"Atomic Red Team test mapping for technique {tech}",
            "author": raw.get("author"),
            "provider": "Atomic",
            "version": "1.0.0",
            "status": "stable",
            "severity": "medium",
            "tags": tag_list,
            "references": raw.get("references", []),
            "platforms": list(set(platforms)),
            "detection_logic": logic,
            "raw": raw
        }
