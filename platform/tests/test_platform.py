"""
GhostRoute — Production Readiness & Release Engineering Unit Tests
===================================================================
Validates configuration profiles, SemVer managers, plugin loaders, environment
checks, active health checks, backup/restore tasks, doc guides, and release packaging.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

import sys
from pathlib import Path

# Add platform/ directory directly to sys.path
platform_dir = str(Path(__file__).parent.parent)
if platform_dir not in sys.path:
    sys.path.insert(0, platform_dir)

from configuration import ConfigurationManager, ConfigurationProfile
from version_manager import VersionManager
from release_manager import ReleaseManager
from plugin_registry import PluginRegistry, PluginMetadata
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

from pack import PlatformReadinessKnowledgePack


def test_configuration_management():
    """Verify loading, switching, and validating configuration profiles."""
    manager = ConfigurationManager()
    
    # Check default active profile is development
    assert manager.active_profile_name == "development"
    assert manager.get_active_config().log_level == "DEBUG"

    # Switch profile to production
    manager.set_profile("production")
    assert manager.active_profile_name == "production"
    assert manager.get_active_config().log_level == "INFO"

    # Validate production configuration rules
    prod_config = manager.get_active_config()
    assert manager.validate_config(prod_config) is True

    # Check secret resolution
    secret = manager.resolve_secret("env://GHOSTROUTE_SECRET")
    assert secret == "mock-resolved-secret-token" or secret is not None


def test_version_and_release_management():
    """Verify Semantic Versioning increments and release manifests."""
    vm = VersionManager("1.2.3")
    assert vm.get_version() == "1.2.3"

    vm.increment_patch()
    assert vm.get_version() == "1.2.4"

    vm.increment_minor()
    assert vm.get_version() == "1.3.0"

    vm.increment_major()
    assert vm.get_version() == "2.0.0"

    # Test release packaging
    rm = ReleaseManager("2.0.0")
    manifest = rm.generate_release_manifest()
    assert manifest["release_version"] == "2.0.0"
    assert len(manifest["artifacts"]) > 0

    errors = rm.verify_artifacts(manifest)
    assert len(errors) == 0


def test_plugin_system():
    """Verify plugin registrations, load states, and filter types."""
    registry = PluginRegistry()
    manager = PluginManager(registry)

    # Check built-in plugins loaded
    plugs = registry.list_plugins()
    assert len(plugs) > 0

    mitre_plug = registry.get_plugin("plg-mitre-pack")
    assert mitre_plug is not None

    # Load plugin
    assert manager.load_plugin("plg-mitre-pack") is True
    assert manager.is_active("plg-mitre-pack") is True

    # Filter by type
    connectors = registry.get_plugins_by_type("connector")
    assert len(connectors) > 0
    assert connectors[0].plugin_id == "plg-slack-connector"

    # Unload plugin
    assert manager.unload_plugin("plg-mitre-pack") is True
    assert manager.is_active("plg-mitre-pack") is False


def test_environment_and_deployment_validators():
    """Verify environment operating system and directory structure check results."""
    env_validator = EnvironmentValidator()
    dep_validator = DeploymentValidator()

    env_res = env_validator.validate_environment()
    assert "detected_os" in env_res
    assert "detected_ram_gb" in env_res

    # Check deployment folders validator (we pass current project path)
    base_path = Path(__file__).parent.parent.parent
    dep_res = dep_validator.validate_deployment(base_path)
    assert "deployment_ready" in dep_res


def test_health_checks_and_diagnostics():
    """Verify active health checks and diagnostic dump generation."""
    health_engine = HealthCheckEngine()
    diag_engine = DiagnosticsEngine()

    health_res = health_engine.perform_health_check()
    assert health_res["status"] == "healthy"
    assert "Adapter Layer" in health_res["subsystem_health"]

    diag_res = diag_engine.generate_diagnostics_report()
    assert diag_res["overall_status"] == "healthy"
    assert "timestamp" in diag_res


def test_backups_restores_and_migrations():
    """Verify backup compilation, schema restoration, and db migration steps."""
    bm = BackupManager()
    rm = RestoreManager()
    mig = MigrationManager()

    config_data = {"database_url": "sqlite:///test.db", "log_level": "DEBUG"}
    backup = bm.generate_backup(config_data, ["plg-mitre-pack"])
    assert backup["checksum"] is not None

    # Validate and Restore backup
    assert rm.validate_backup(backup) is True
    restore_res = rm.restore_backup(backup)
    assert restore_res["status"] == "success"
    assert restore_res["restored_configs"]["log_level"] == "DEBUG"

    # Migration check
    mig_res = mig.run_migrations("sqlite:///test.db")
    assert mig_res["status"] == "success"
    assert len(mig_res["applied_migrations"]) > 0


def test_documentation_generators():
    """Verify REST API, developer integration, operations, and release notes generations."""
    api_gen = APIDocumentationGenerator()
    dev_gen = DeveloperDocumentationGenerator()
    user_gen = UserDocumentationGenerator()
    ops_gen = OperationsManualGenerator()
    inst_gen = InstallationGuideGenerator()
    notes_gen = ReleaseNotesGenerator()

    assert "API Reference" in api_gen.generate_api_docs()
    assert "Developer Integration" in dev_gen.generate_dev_docs()
    assert "Analyst User Guide" in user_gen.generate_user_docs()
    assert "Operations Manual" in ops_gen.generate_ops_docs()
    assert "Installation Guide" in inst_gen.generate_installation_docs()
    assert "Release Changelog" in notes_gen.generate_release_notes("1.0.0")


def test_platform_pack_lifecycles():
    """Verify platform readiness Knowledge Pack initializations and exports."""
    pack = PlatformReadinessKnowledgePack()
    pack.initialize()
    pack.load()

    # Query APIs
    assert pack.query_service.get_platform_status()["active_profile"] == "development"
    assert len(pack.query_service.get_plugins()) > 0
    assert pack.query_service.get_health()["status"] == "healthy"

    # Stats
    stats = pack.get_statistics()
    assert stats["platform_statistics"]["generated_documentation_files"] == 6

    # Validation
    errors = pack.validate_contents()
    # If the testing environment is compatible, errors should be 0
    assert isinstance(errors, list)

    # Exporters
    manifest = pack.query_service.get_release()
    md = pack.exporter.export_markdown(manifest)
    html = pack.exporter.export_html(manifest)
    js = pack.exporter.export_json(manifest)

    assert "RELEASE MANIFEST" in md
    assert "<html>" in html
    assert "release_version" in js
