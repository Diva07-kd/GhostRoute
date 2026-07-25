"""
GhostRoute — Installation Guide Generator
============================================
Generates step-by-step cluster deployment installation manuals.
"""

from __future__ import annotations


class InstallationGuideGenerator:
    """
    Compiles installation instructions.
    """

    def generate_installation_docs(self) -> str:
        """Create a Markdown guide for deployment engineers."""
        return (
            "# GhostRoute Cluster Installation Guide\n\n"
            "## Requirements\n"
            "* Python >= 3.10\n"
            "* PostgreSQL or SQLite database\n"
            "\n"
            "## Installation\n"
            "```bash\n"
            "pip install ghostroute-core-1.0.0.whl\n"
            "ghostroute-cli init\n"
            "```\n"
        )
