"""
GhostRoute — Knowledge Pack Central Manager
=============================================
Unified lifecycle controller for managing Knowledge Pack registration,
configuration persistence, auto-discovery, version pinning, and health audits.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.loader import KnowledgePackLoader
from ghostroute.knowledge.models import PackConfig, PackStatus, SemanticVersion
from ghostroute.knowledge.registry import KnowledgePackRegistry

log = structlog.get_logger(__name__)


class KnowledgePackManager:
    """
    Top-level manager unifying Registry, Loader, Validator, and Configuration.
    """

    def __init__(
        self,
        packs_dir: Optional[Path] = None,
        registry: Optional[KnowledgePackRegistry] = None,
    ) -> None:
        self.packs_dir = packs_dir or Path("knowledge_packs")
        self.registry = registry or KnowledgePackRegistry()
        self.loader = KnowledgePackLoader(registry=self.registry)

    def initialize_packs(self) -> List[BaseKnowledgePack]:
        """Auto-discover and load all Knowledge Packs from packs_dir."""
        log.info("initializing_knowledge_pack_framework", packs_dir=str(self.packs_dir))
        return self.loader.discover_and_load_all(self.packs_dir)

    def get_pack(self, pack_name: str) -> Optional[BaseKnowledgePack]:
        """Retrieve a registered Knowledge Pack by slug name."""
        return self.registry.lookup(pack_name)

    def enable_pack(self, pack_name: str) -> bool:
        """Enable a Knowledge Pack."""
        return self.registry.enable(pack_name)

    def disable_pack(self, pack_name: str) -> bool:
        """Disable a Knowledge Pack."""
        return self.registry.disable(pack_name)

    def pin_version(self, pack_name: str, target_version: str) -> bool:
        """
        Pin a pack to a specific target semantic version.
        Fails if current version is incompatible with pinned version.
        """
        pack = self.get_pack(pack_name)
        if not pack:
            raise KeyError(f"Knowledge Pack '{pack_name}' not registered.")

        current_ver = SemanticVersion.parse(pack.metadata.version)
        pinned_ver = SemanticVersion.parse(target_version)

        if not current_ver.is_compatible_with(pinned_ver):
            raise ValueError(
                f"Cannot pin pack '{pack_name}' to version {target_version}; "
                f"current version {pack.metadata.version} is incompatible."
            )

        pack.config.version_pin = target_version
        log.info("pack_version_pinned", pack_name=pack_name, version=target_version)
        return True

    def set_read_only(self, pack_name: str, read_only: bool = True) -> bool:
        """Set read-only status for a Knowledge Pack."""
        pack = self.get_pack(pack_name)
        if not pack:
            raise KeyError(f"Knowledge Pack '{pack_name}' not registered.")

        pack.config.read_only = read_only
        log.info("pack_read_only_updated", pack_name=pack_name, read_only=read_only)
        return True

    def get_health_report(self) -> Dict[str, Any]:
        """Generate a complete diagnostic health summary across all registered packs."""
        packs = self.registry.list()

        active_count = sum(1 for p in packs if p.status == PackStatus.ACTIVE)
        disabled_count = sum(1 for p in packs if p.status == PackStatus.DISABLED)
        error_count = sum(1 for p in packs if p.status == PackStatus.ERROR)

        tactics_coverage: set[str] = set()
        techniques_coverage: set[str] = set()

        for p in packs:
            if p.status == PackStatus.ACTIVE:
                tactics_coverage.update(p.metadata.supported_tactics)
                techniques_coverage.update(p.metadata.supported_techniques)

        return {
            "total_registered": len(packs),
            "active": active_count,
            "disabled": disabled_count,
            "error": error_count,
            "tactics_covered": sorted(list(tactics_coverage)),
            "techniques_covered": sorted(list(techniques_coverage)),
            "packs": [p.get_summary() for p in packs],
        }
