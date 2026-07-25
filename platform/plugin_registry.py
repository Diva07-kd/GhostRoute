"""
GhostRoute — Plugin Registry
===============================
Maintains catalogs of third-party plugins and customized adapter hooks.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class PluginMetadata(BaseModel):
    """Immutable model representing plugin details."""

    plugin_id: str = Field(..., description="Unique plugin ID")
    name: str = Field(..., description="Display name")
    plugin_type: str = Field(..., description="Type (detection, knowledge, export, connector)")
    version: str = Field(default="1.0.0")
    enabled: bool = Field(default=True)


class PluginRegistry:
    """
    Catalog of registered plugins and adapters.
    """

    def __init__(self) -> None:
        self._plugins: Dict[str, PluginMetadata] = {}
        self._load_standard_plugins()

    def register_plugin(self, plugin: PluginMetadata) -> None:
        """Register a new plugin into the active catalog."""
        self._plugins[plugin.plugin_id] = plugin

    def get_plugin(self, plugin_id: str) -> Optional[PluginMetadata]:
        """Lookup a plugin by its ID."""
        return self._plugins.get(plugin_id)

    def list_plugins(self) -> List[PluginMetadata]:
        """List all plugins in the registry."""
        return list(self._plugins.values())

    def get_plugins_by_type(self, plugin_type: str) -> List[PluginMetadata]:
        """Filter registered plugins by type."""
        return [p for p in self._plugins.values() if p.plugin_type.lower() == plugin_type.lower()]

    def _load_standard_plugins(self) -> None:
        """Pre-populate registry with built-in modules."""
        standards = [
            PluginMetadata(plugin_id="plg-mitre-pack", name="MITRE ATT&CK Knowledge Pack", plugin_type="knowledge"),
            PluginMetadata(plugin_id="plg-anomaly-detector", name="autoencoder Anomaly Detector", plugin_type="detection"),
            PluginMetadata(plugin_id="plg-markdown-exporter", name="Markdown Exporter", plugin_type="export"),
            PluginMetadata(plugin_id="plg-slack-connector", name="Slack Notification Connector", plugin_type="connector")
        ]
        for p in standards:
            self.register_plugin(p)
