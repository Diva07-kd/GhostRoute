"""
GhostRoute — Log Source Category Mapper
"""

from __future__ import annotations

from typing import Dict, Any, List, Set


class LogsourceMapper:
    """
    Standardizes categories of log sources (e.g., Category: Process Creation).
    """

    def normalize_logsource(self, logsource: Dict[str, Any], query: str = "") -> List[str]:
        res = set()
        
        category = logsource.get("category", "")
        service = logsource.get("service", "")
        product = logsource.get("product", "")
        
        for item in [category, service, product]:
            if item:
                res.add(str(item).lower().strip())
                
        query_lower = query.lower()
        if "process" in query_lower or "parent.name" in query_lower or "powershell" in query_lower:
            res.add("process_creation")
        if "registry" in query_lower or "reg.exe" in query_lower:
            res.add("registry")
        if "network" in query_lower or "port" in query_lower or "ip" in query_lower:
            res.add("network_connection")
            
        return list(res)
