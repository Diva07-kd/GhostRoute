"""
GhostRoute — Platform Statistics Engine
==========================================
Aggregates active plugins, configuration counts, and documentation files statistics.
"""

from __future__ import annotations

from typing import List, Dict, Any


class PlatformStatisticsCompiler:
    """
    Compiles KPIs over platform registries and settings.
    """

    def compile_statistics(
        self,
        plugins_count: int,
        active_plugins: int,
        config_count: int,
        docs_count: int
    ) -> Dict[str, Any]:
        """Aggregate platform counts and metrics."""
        return {
            "platform_statistics": {
                "total_plugins": plugins_count,
                "active_plugins": active_plugins,
                "total_configuration_profiles": config_count,
                "generated_documentation_files": docs_count
            }
        }
