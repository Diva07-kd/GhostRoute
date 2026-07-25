"""
GhostRoute — Unit Tests for Knowledge Pack Infrastructure
===========================================================
Tests registry, loader, validator, configuration, metadata, lifecycle,
registration, enable/disable, semantic versioning, and error handling.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.loader import GenericKnowledgePack, KnowledgePackLoader
from ghostroute.knowledge.manager import KnowledgePackManager
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus, SemanticVersion
from ghostroute.knowledge.registry import KnowledgePackRegistry
from ghostroute.knowledge.validator import KnowledgePackValidator


class SampleMockPack(BaseKnowledgePack):
    """Concrete mock Knowledge Pack for testing."""

    def __init__(self, name: str = "mock_pack", version: str = "1.0.0", priority: int = 100) -> None:
        super().__init__()
        self._meta = PackMetadata(
            name=name,
            title="Mock Test Pack",
            description="Testing Knowledge Pack Infrastructure",
            version=version,
            author="Test Runner",
            license="MIT",
            supported_tactics=["Credential Access"],
            supported_techniques=["T1558.003"],
            priority=priority,
        )
        self.init_called = False
        self.load_called = False
        self.unload_called = False

    @property
    def metadata(self) -> PackMetadata:
        return self._meta

    def initialize(self) -> bool:
        self.init_called = True
        return True

    def load(self) -> bool:
        self.load_called = True
        return True

    def unload(self) -> bool:
        self.unload_called = True
        return True

    def validate_contents(self) -> list[str]:
        return []


def test_semantic_version():
    v1 = SemanticVersion.parse("1.2.3")
    v2 = SemanticVersion.parse("1.2.4")
    v3 = SemanticVersion.parse("2.0.0")

    assert str(v1) == "1.2.3"
    assert v2 > v1
    assert v3 > v2
    assert v2.is_compatible_with(v1)
    assert not v1.is_compatible_with(v3)


def test_pack_registry_lifecycle():
    registry = KnowledgePackRegistry()
    pack = SampleMockPack(name="test_pack_1")

    # Register
    assert registry.register(pack)
    assert pack.status == PackStatus.ACTIVE
    assert pack.init_called
    assert pack.load_called

    # Lookup & List
    assert registry.lookup("test_pack_1") == pack
    assert len(registry.list()) == 1

    # Disable
    assert registry.disable("test_pack_1")
    assert pack.status == PackStatus.DISABLED
    assert not pack.config.enabled

    # Enable
    assert registry.enable("test_pack_1")
    assert pack.status == PackStatus.ACTIVE
    assert pack.config.enabled

    # Reload
    assert registry.reload("test_pack_1")
    assert pack.status == PackStatus.ACTIVE

    # Unregister
    assert registry.unregister("test_pack_1")
    assert registry.lookup("test_pack_1") is None
    assert pack.unload_called


def test_registry_duplicate_error():
    registry = KnowledgePackRegistry()
    pack1 = SampleMockPack(name="duplicate_pack")
    pack2 = SampleMockPack(name="duplicate_pack")

    registry.register(pack1)
    with pytest.raises(KeyError):
        registry.register(pack2)


def test_validator_errors():
    validator = KnowledgePackValidator()

    # Invalid metadata name
    invalid_pack = SampleMockPack(name="Invalid Name!")
    errors = validator.validate_pack(invalid_pack)
    assert len(errors) > 0
    assert "Invalid pack name slug format" in errors[0]


def test_pack_loader_manifest_parsing(tmp_path: Path):
    pack_dir = tmp_path / "test_loader_pack"
    pack_dir.mkdir()

    manifest_data = {
        "name": "loader_test_pack",
        "title": "Loader Test",
        "description": "Directory loader test",
        "version": "1.0.0",
        "supported_tactics": ["Execution"],
        "supported_techniques": ["T1059"],
    }
    manifest_file = pack_dir / "pack.json"
    manifest_file.write_text(json.dumps(manifest_data), encoding="utf-8")

    registry = KnowledgePackRegistry()
    loader = KnowledgePackLoader(registry=registry)

    pack = loader.load_pack_from_dir(pack_dir)
    assert pack is not None
    assert pack.metadata.name == "loader_test_pack"
    assert registry.lookup("loader_test_pack") is not None


def test_knowledge_pack_manager(tmp_path: Path):
    registry = KnowledgePackRegistry()
    manager = KnowledgePackManager(packs_dir=tmp_path, registry=registry)

    # Register pack manually
    pack = SampleMockPack(name="managed_pack", version="1.5.0")
    registry.register(pack)

    # Version pinning
    assert manager.pin_version("managed_pack", "1.0.0")
    assert pack.config.version_pin == "1.0.0"

    with pytest.raises(ValueError):
        manager.pin_version("managed_pack", "2.0.0")  # Incompatible major version

    # Read-only state
    assert manager.set_read_only("managed_pack", True)
    assert pack.config.read_only
    with pytest.raises(PermissionError):
        pack.update()

    # Health Report
    report = manager.get_health_report()
    assert report["total_registered"] == 1
    assert report["active"] == 1
    assert "Credential Access" in report["tactics_covered"]
    assert "T1558.003" in report["techniques_covered"]
