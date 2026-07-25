"""
GhostRoute — Platform Query API
==================================
Exposes lookup and analytics search APIs for active configurations, plugins, and SemVer versions.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from configuration import ConfigurationManager, ConfigurationProfile
from plugin_registry import PluginRegistry, PluginMetadata
from health_check import HealthCheckEngine
from release_manager import ReleaseManager


class PlatformQueryService:
    """
    Search and search query API layer for settings, plugins, and deployment states.
    """

    def __init__(
        self,
        config_manager: ConfigurationManager,
        plugin_registry: PluginRegistry,
        health_engine: HealthCheckEngine,
        release_manager: ReleaseManager
    ) -> None:
        self.config_manager = config_manager
        self.plugin_registry = plugin_registry
        self.health_engine = health_engine
        self.release_manager = release_manager

    def get_platform_status(self) -> Dict[str, Any]:
        """Retrieve overall platform active metrics summary."""
        return {
            "active_profile": self.config_manager.active_profile_name,
            "plugins_registered": len(self.plugin_registry.list_plugins()),
            "release_version": self.release_manager.version
        }

    def get_configuration(self) -> ConfigurationProfile:
        """Lookup active ConfigurationProfile."""
        return self.config_manager.get_active_config()

    def get_plugins(self) -> List[PluginMetadata]:
        """List all registered plugins."""
        return self.plugin_registry.list_plugins()

    def get_release(self) -> Dict[str, Any]:
        """Retrieve release manifests listing Wheel/ZIP artifacts."""
        return self.release_manager.generate_release_manifest()

    def get_health(self) -> Dict[str, Any]:
        """Perform active diagnostic health check."""
        return self.health_engine.perform_health_check()
