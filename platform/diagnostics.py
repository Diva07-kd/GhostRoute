"""
GhostRoute — System Diagnostics Engine
=========================================
Generates diagnostic status dumps including dependency checks and health reports.
"""

from __future__ import annotations

import datetime
from typing import Dict, Any
from health_check import HealthCheckEngine
from dependency_checker import DependencyChecker


class DiagnosticsEngine:
    """
    Assembles diagnostic dumps for platform operators.
    """

    def __init__(self) -> None:
        self.health_engine = HealthCheckEngine()
        self.dep_checker = DependencyChecker()

    def generate_diagnostics_report(self) -> Dict[str, Any]:
        """Compile complete system status diagnostics."""
        health = self.health_engine.perform_health_check()
        deps = self.dep_checker.check_dependencies()

        return {
            "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            "overall_status": health["status"],
            "subsystem_health": health["subsystem_health"],
            "dependencies_status": {
                "all_satisfied": deps["all_satisfied"],
                "missing": deps["missing_packages"]
            },
            "system_resources": {
                "cpu_cores": psutil_cpu_count()
            }
        }


def psutil_cpu_count() -> int:
    try:
        import psutil
        return psutil.cpu_count()
    except Exception:
        return 4
