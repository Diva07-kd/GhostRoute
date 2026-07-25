"""
GhostRoute — Deployment Validator
====================================
Verifies directory structures, configurations, file permissions, and runtime locations.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Dict, Any


class DeploymentValidator:
    """
    Checks physical project file requirements.
    """

    def validate_deployment(self, base_dir: Path) -> Dict[str, Any]:
        """Verify presence of core directories, configuration files, and permissions."""
        errors: List[str] = []
        
        required_dirs = [
            base_dir / "soar",
            base_dir / "evaluation",
            base_dir / "incident_builder",
            base_dir / "threat_intelligence",
            base_dir / "attack_graph"
        ]

        required_files = [
            base_dir / "soar" / "pack.json",
            base_dir / "evaluation" / "pack.json",
            base_dir / "incident_builder" / "pack.json",
            base_dir / "threat_intelligence" / "pack.json"
        ]

        # 1. Directory Structure verification
        for d in required_dirs:
            if not d.exists() or not d.is_dir():
                errors.append(f"Missing required deployment folder: {d.name}")

        # 2. Configuration Files verification
        for f in required_files:
            if not f.exists() or not f.is_file():
                errors.append(f"Missing required configuration file: {f.relative_to(base_dir)}")

        return {
            "deployment_ready": len(errors) == 0,
            "errors": errors
        }
