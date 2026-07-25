"""
GhostRoute — Knowledge Pack Loader
====================================
Discovers, parses, dynamically instantiates, and loads Knowledge Packs from disk.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

import structlog
import yaml

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata
from ghostroute.knowledge.registry import KnowledgePackRegistry

log = structlog.get_logger(__name__)


class GenericKnowledgePack(BaseKnowledgePack):
    """
    Default concrete implementation of BaseKnowledgePack for manifest-based packs.
    Instantiated automatically when discovering file-based Knowledge Packs.
    """

    def __init__(
        self,
        metadata: PackMetadata,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata = metadata
        self._content_loaded = False

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("generic_pack_initialized", pack_name=self.metadata.name)
        return True

    def load(self) -> bool:
        self._content_loaded = True
        log.info("generic_pack_loaded", pack_name=self.metadata.name)
        return True

    def unload(self) -> bool:
        self._content_loaded = False
        log.info("generic_pack_unloaded", pack_name=self.metadata.name)
        return True

    def validate_contents(self) -> List[str]:
        return []


class KnowledgePackLoader:
    """
    Discovers, parses, and loads Knowledge Packs from filesystem directories.
    """

    def __init__(self, registry: Optional[KnowledgePackRegistry] = None) -> None:
        self.registry = registry or KnowledgePackRegistry()

    def load_pack_from_dir(self, pack_dir: Path) -> Optional[BaseKnowledgePack]:
        """Load a single Knowledge Pack from a directory containing a pack manifest."""
        if not pack_dir.exists() or not pack_dir.is_dir():
            log.warning("pack_dir_invalid", path=str(pack_dir))
            return None

        manifest_file = pack_dir / "pack.json"
        if not manifest_file.exists():
            manifest_file = pack_dir / "pack.yaml"
        if not manifest_file.exists():
            manifest_file = pack_dir / "pack.yml"

        if not manifest_file.exists():
            log.debug("no_manifest_found_in_dir", path=str(pack_dir))
            return None

        try:
            metadata = self.parse_manifest(manifest_file)
            
            # Check for dynamic pack module (e.g. pack.py)
            python_pack = pack_dir / "pack.py"
            pack_class = None
            if python_pack.exists():
                import importlib.util
                import inspect
                module_name = f"ghostroute.knowledge_packs.{pack_dir.name}"
                spec = importlib.util.spec_from_file_location(module_name, python_pack)
                if spec and spec.loader:
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)
                    for name_class, obj in inspect.getmembers(module, inspect.isclass):
                        if issubclass(obj, BaseKnowledgePack) and obj not in (BaseKnowledgePack, GenericKnowledgePack):
                            pack_class = obj
                            break

            if pack_class:
                pack = pack_class(metadata=metadata, pack_dir=pack_dir)
            else:
                pack = GenericKnowledgePack(metadata=metadata, pack_dir=pack_dir)
                
            self.registry.register(pack)
            log.info("pack_loaded_from_dir", pack_name=metadata.name, path=str(pack_dir), dynamic=pack_class is not None)
            return pack
        except Exception as exc:
            log.error("failed_to_load_pack_from_dir", path=str(pack_dir), error=str(exc))
            raise

    def discover_and_load_all(self, base_dir: Path) -> List[BaseKnowledgePack]:
        """Scan a parent directory and load all valid Knowledge Packs found in subdirectories."""
        loaded_packs: List[BaseKnowledgePack] = []

        if not base_dir.exists() or not base_dir.is_dir():
            log.warning("knowledge_packs_base_dir_missing", path=str(base_dir))
            return loaded_packs

        for sub_dir in sorted(base_dir.iterdir()):
            if sub_dir.is_dir() and not sub_dir.name.startswith((".", "_")):
                try:
                    pack = self.load_pack_from_dir(sub_dir)
                    if pack:
                        loaded_packs.append(pack)
                except Exception as exc:
                    log.error("error_loading_discovered_pack", sub_dir=str(sub_dir), error=str(exc))

        log.info("discovery_completed", count=len(loaded_packs), base_dir=str(base_dir))
        return loaded_packs

    @staticmethod
    def parse_manifest(manifest_path: Path) -> PackMetadata:
        """Parse a JSON or YAML manifest file into a PackMetadata model."""
        content = manifest_path.read_text(encoding="utf-8")

        if manifest_path.suffix.lower() == ".json":
            data = json.loads(content)
        else:
            data = yaml.safe_load(content)

        if not isinstance(data, dict):
            raise ValueError(f"Manifest data must be a dictionary: {manifest_path}")

        return PackMetadata(**data)
