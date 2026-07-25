"""
GhostRoute — API Documentation Generator
=========================================
Generates technical API documentation specifications.
"""

from __future__ import annotations


class APIDocumentationGenerator:
    """
    Compiles REST API specification guides.
    """

    def generate_api_docs(self) -> str:
        """Create a Markdown guide of the API endpoints."""
        return (
            "# GhostRoute API Reference Manual\n\n"
            "## Endpoints\n"
            "* `POST /api/v1/ingest`: Raw telemetry event ingestion\n"
            "* `GET /api/v1/incidents`: Query active incident logs\n"
            "* `POST /api/v1/soar/approve`: Approve pending playbook gates\n"
        )
