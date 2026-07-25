"""
GhostRoute — Abstract Base Class for Knowledge Packs
=====================================================
Defines the standard interface and lifecycle contract that every future
Knowledge Pack (ATT&CK, SigmaHQ, Elastic, LOLBAS, OSSEM, MISP, etc.) must implement.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog

from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus

log = structlog.get_logger(__name__)


class BaseKnowledgePack(ABC):
    """
    Abstract Base Class for modular GhostRoute Knowledge Packs.
    Every knowledge source plugin must inherit from this class and implement
    its lifecycle contracts.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        self.pack_dir = pack_dir
        self.config = config or PackConfig()
        self.status = PackStatus.UNINITIALIZED
        self.error_message: Optional[str] = None
        self._metadata: Optional[PackMetadata] = None

    @property
    @abstractmethod
    def metadata(self) -> PackMetadata:
        """Return the PackMetadata descriptor for this Knowledge Pack."""
        pass

    @abstractmethod
    def initialize(self) -> bool:
        """
        Initialize the Knowledge Pack.
        Verifies local assets, loads schema dependencies, and prepares resources.
        """
        pass

    @abstractmethod
    def load(self) -> bool:
        """
        Load knowledge content into memory.
        Parses rules, taxonomy dictionaries, or threat indicators.
        """
        pass

    @abstractmethod
    def unload(self) -> bool:
        """Unload content from memory and free held resources."""
        pass

    @abstractmethod
    def validate_contents(self) -> List[str]:
        """
        Perform deep validation of internal rules/schemas.
        Returns a list of validation error strings (empty list if valid).
        """
        pass

    def update(self) -> bool:
        """
        Optional update hook to refresh rules or data feeds.
        Raises PermissionError if pack is marked read-only.
        """
        if self.config.read_only:
            log.warning("pack_update_blocked_read_only", pack_name=self.metadata.name)
            raise PermissionError(f"Knowledge Pack '{self.metadata.name}' is read-only and cannot be updated.")
        log.info("pack_update_triggered", pack_name=self.metadata.name)
        return True

    def enable(self) -> None:
        """Enable this knowledge pack."""
        self.config.enabled = True
        if self.status == PackStatus.DISABLED:
            self.status = PackStatus.ACTIVE
        log.info("pack_enabled", pack_name=self.metadata.name)

    def disable(self) -> None:
        """Disable this knowledge pack."""
        self.config.enabled = False
        self.status = PackStatus.DISABLED
        log.info("pack_disabled", pack_name=self.metadata.name)

    def get_summary(self) -> Dict[str, Any]:
        """Return a structured summary of the pack status and capabilities."""
        meta = self.metadata
        return {
            "name": meta.name,
            "title": meta.title,
            "version": meta.version,
            "status": self.status.value,
            "enabled": self.config.enabled,
            "read_only": self.config.read_only,
            "tactics_count": len(meta.supported_tactics),
            "techniques_count": len(meta.supported_techniques),
            "error": self.error_message,
        }
