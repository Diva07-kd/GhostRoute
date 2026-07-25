"""
GhostRoute — Platform Readiness Knowledge Pack
================================================
Integrates config profiles, plugin loaders, backup managers, diagnostics, and documentation helpers.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional, Dict
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus

from configuration import ConfigurationManager
from version_manager import VersionManager
from release_manager import ReleaseManager
from plugin_registry import PluginRegistry
from plugin_manager import PluginManager
from dependency_checker import DependencyChecker
from environment_validator import EnvironmentValidator
from deployment_validator import DeploymentValidator
from health_check import HealthCheckEngine
from diagnostics import DiagnosticsEngine
from migration_manager import MigrationManager
from backup_manager import BackupManager
from restore_manager import RestoreManager

# Documentation imports
from api_documentation import APIDocumentationGenerator
from developer_documentation import DeveloperDocumentationGenerator
from user_documentation import UserDocumentationGenerator
from operations_manual import OperationsManualGenerator
from installation_generator import InstallationGuideGenerator
from release_notes import ReleaseNotesGenerator

from statistics import PlatformStatisticsCompiler
from validators import PlatformValidator
from export import PlatformExporter

log = structlog.get_logger(__name__)


class PlatformReadinessKnowledgePack(BaseKnowledgePack):
    """
    Stateful platform readiness, packing, and validation Knowledge Pack.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None

        # Core Subsystems
        self.config_manager = ConfigurationManager()
        self.version_manager = VersionManager("1.0.0")
        self.release_manager = ReleaseManager("1.0.0")
        
        self.plugin_registry = PluginRegistry()
        self.plugin_manager = PluginManager(self.plugin_registry)
        
        self.dep_checker = DependencyChecker()
        self.env_validator = EnvironmentValidator()
        self.deployment_validator = DeploymentValidator()
        self.health_engine = HealthCheckEngine()
        self.diagnostics_engine = DiagnosticsEngine()
        
        self.migration_manager = MigrationManager()
        self.backup_manager = BackupManager()
        self.restore_manager = RestoreManager()

        # Documentation Generators
        self.api_doc_gen = APIDocumentationGenerator()
        self.dev_doc_gen = DeveloperDocumentationGenerator()
        self.user_doc_gen = UserDocumentationGenerator()
        self.ops_doc_gen = OperationsManualGenerator()
        self.inst_doc_gen = InstallationGuideGenerator()
        self.notes_gen = ReleaseNotesGenerator()

        self.stats_compiler = PlatformStatisticsCompiler()
        self.validator = PlatformValidator()
        self.exporter = PlatformExporter()

        self.query_service = None

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("name", "platform"),
                    title=data.get("title", "Platform Readiness Pack"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Team"),
                    license=data.get("license", "Apache-2.0"),
                    priority=data.get("priority", 180),
                )
            else:
                self._metadata = PackMetadata(
                    name="platform",
                    title="Platform Readiness Engine",
                    description="Validates OS, SemVer versions, configs, and packages deployment wheels.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=180,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Clear state and reset configs."""
        self.config_manager = ConfigurationManager()
        self.version_manager = VersionManager("1.0.0")
        self.release_manager = ReleaseManager("1.0.0")
        self.plugin_registry = PluginRegistry()
        self.plugin_manager = PluginManager(self.plugin_registry)
        self._sync_query_service()
        log.info("platform_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def _sync_query_service(self) -> None:
        from platform.query import PlatformQueryService
        self.query_service = PlatformQueryService(
            config_manager=self.config_manager,
            plugin_registry=self.plugin_registry,
            health_engine=self.health_engine,
            release_manager=self.release_manager
        )

    def validate_contents(self) -> List[str]:
        """Perform validation scan checking OS, python packages, and active health check statuses."""
        env = self.env_validator.validate_environment()
        deps = self.dep_checker.check_dependencies()
        health = self.health_engine.perform_health_check()

        return self.validator.validate_platform_readiness(
            env_status=env,
            dep_status=deps,
            health_status=health
        )

    def get_statistics(self) -> Any:
        """Aggregate active plugins, configs, and documentation counts."""
        plugins = self.plugin_registry.list_plugins()
        active_plugins = [p for p in plugins if self.plugin_manager.is_active(p.plugin_id)]
        
        return self.stats_compiler.compile_statistics(
            plugins_count=len(plugins),
            active_plugins=len(active_plugins),
            config_count=len(self.config_manager.profiles),
            docs_count=6 # Total count of documentation guides (API, Developer, User, Admin, Installation, Release Notes)
        )
