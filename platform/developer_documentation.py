"""
GhostRoute — Developer Documentation Generator
================================================
Generates developer onboarding and integration guides.
"""

from __future__ import annotations


class DeveloperDocumentationGenerator:
    """
    Compiles developer reference guides.
    """

    def generate_dev_docs(self) -> str:
        """Create a Markdown guide for developers."""
        return (
            "# GhostRoute Developer Integration Guide\n\n"
            "## Customizing Plugins\n"
            "Developers can build customized detection plugins by subclassing `BaseKnowledgePack`.\n"
            "Initialize your packs and configure `pack.json` files within `knowledge_packs/` directories.\n"
        )
