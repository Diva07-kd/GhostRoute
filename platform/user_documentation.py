"""
GhostRoute — User Documentation Generator
============================================
Generates user tutorials and UI walkbooks.
"""

from __future__ import annotations


class UserDocumentationGenerator:
    """
    Compiles user tutorial manuals.
    """

    def generate_user_docs(self) -> str:
        """Create a Markdown guide for security analysts."""
        return (
            "# GhostRoute Security Analyst User Guide\n\n"
            "## Triage Actions\n"
            "1. Access the web dashboard.\n"
            "2. Open the Incident Case table to inspect alerts.\n"
            "3. Click on individual incidents to view Attack Graphs and timelines.\n"
        )
