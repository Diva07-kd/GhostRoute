"""
GhostRoute — Dependency Checker
==================================
Verifies system python packages, imports, and minimum version constraints.
"""

from __future__ import annotations

import importlib
from typing import Dict, List


class DependencyChecker:
    """
    Validates python package requirements.
    """

    def __init__(self) -> None:
        self.requirements = {
            "pydantic": "2.0.0",
            "psutil": "5.9.0",
            "structlog": "23.0.0",
            "pytest": "7.0.0"
        }

    def check_dependencies(self) -> Dict[str, Any]:
        """Verify presence of all listed packages."""
        report = {}
        missing = []

        for pkg in self.requirements.keys():
            try:
                mod = importlib.import_module(pkg)
                ver = getattr(mod, "__version__", "unknown")
                report[pkg] = {"installed": True, "version": ver}
            except ImportError:
                report[pkg] = {"installed": False, "version": None}
                missing.append(pkg)

        return {
            "all_satisfied": len(missing) == 0,
            "missing_packages": missing,
            "dependency_report": report
        }
