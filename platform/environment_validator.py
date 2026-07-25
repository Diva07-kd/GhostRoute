"""
GhostRoute — Environment Validator
=====================================
Assesses system compatibility, OS settings, and physical memory parameters.
"""

from __future__ import annotations

import sys
import psutil
from typing import Dict, Any, List


class EnvironmentValidator:
    """
    Evaluates physical runtime constraints.
    """

    def validate_environment(self) -> Dict[str, Any]:
        """Verify python version, OS compatibility, and physical memory size."""
        errors: List[str] = []
        
        # 1. Python Version check (require >= 3.10)
        py_major, py_minor = sys.version_info.major, sys.version_info.minor
        if py_major < 3 or (py_major == 3 and py_minor < 10):
            errors.append(f"Python version must be >= 3.10. Detected version: {sys.version}")

        # 2. OS platform check
        sys_plat = sys.platform.lower()
        if "win" in sys_plat:
            current_os = "windows"
        elif "linux" in sys_plat:
            current_os = "linux"
        elif "darwin" in sys_plat:
            current_os = "darwin"
        else:
            current_os = sys_plat
            errors.append(f"Unsupported operating system platform: {sys_plat}")

        # 3. Host Memory check (require >= 4GB RAM for production, 2GB for dev)
        ram_gb = psutil.virtual_memory().total / (1024.0 * 1024.0 * 1024.0)
        if ram_gb < 2.0:
            errors.append(f"System memory is below minimum requirement of 2.0GB: {ram_gb:.1f}GB RAM")

        return {
            "compatible": len(errors) == 0,
            "detected_os": current_os,
            "detected_ram_gb": round(ram_gb, 2),
            "errors": errors
        }
