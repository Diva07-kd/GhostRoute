"""
GhostRoute — Plugin Manager
==============================
Handles plugin initialization, activation states, and compatibility checks.
"""

from __future__ import annotations

import structlog
from typing import Dict
from plugin_registry import PluginRegistry, PluginMetadata

log = structlog.get_logger(__name__)


class PluginManager:
    """
    Coordinates plugin loading and status checks.
    """

    def __init__(self, registry: PluginRegistry) -> None:
        self.registry = registry
        self.active_plugins: Dict[str, bool] = {}

    def load_plugin(self, plugin_id: str) -> bool:
        """Load and initialize a plugin from the registry."""
        plug = self.registry.get_plugin(plugin_id)
        if not plug:
            log.error("plugin_load_failed_not_found", plugin_id=plugin_id)
            return False

        # Simulate compatibility verification (e.g. valid SemVer match)
        if not plug.enabled:
            log.warn("plugin_load_skipped_disabled", plugin_id=plugin_id)
            return False

        self.active_plugins[plugin_id] = True
        log.info("plugin_loaded_successfully", plugin_id=plugin_id, name=plug.name)
        return True

    def unload_plugin(self, plugin_id: str) -> bool:
        """Unload and disable an active plugin."""
        if plugin_id not in self.active_plugins:
            return False
        
        self.active_plugins[plugin_id] = False
        log.info("plugin_unloaded_successfully", plugin_id=plugin_id)
        return True

    def is_active(self, plugin_id: str) -> bool:
        """Check if a plugin is loaded and active."""
        return self.active_plugins.get(plugin_id, False)
