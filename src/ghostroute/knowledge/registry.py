"""
GhostRoute — Knowledge Pack Central Registry
===============================================
Thread-safe central registry managing registration, state toggling, lookup,
and dynamic reloading of Knowledge Packs.
"""

from __future__ import annotations

import threading
from typing import Dict, List, Optional

import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackStatus
from ghostroute.knowledge.validator import KnowledgePackValidator

log = structlog.get_logger(__name__)


class KnowledgePackRegistry:
    """
    Central thread-safe registry for Knowledge Packs in GhostRoute.
    Handles pack lifecycle transitions, state lookups, and validation checks.
    """

    def __init__(self) -> None:
        self._packs: Dict[str, BaseKnowledgePack] = {}
        self._lock = threading.RLock()
        self.validator = KnowledgePackValidator()

    def register(self, pack: BaseKnowledgePack, validate: bool = True) -> bool:
        """
        Register a Knowledge Pack into the registry.
        If validate=True, runs validation prior to adding.
        """
        with self._lock:
            metadata = pack.metadata
            name = metadata.name

            if name in self._packs:
                log.warning("pack_already_registered", pack_name=name)
                raise KeyError(f"Knowledge Pack '{name}' is already registered.")

            if validate:
                errors = self.validator.validate_pack(pack)
                if errors:
                    pack.status = PackStatus.ERROR
                    pack.error_message = "; ".join(errors)
                    log.error("pack_registration_failed_validation", pack_name=name, errors=errors)
                    raise ValueError(f"Knowledge Pack '{name}' failed validation: {'; '.join(errors)}")

            # Initialize pack resources
            try:
                pack.status = PackStatus.LOADING
                if pack.initialize():
                    if pack.config.enabled:
                        pack.load()
                        pack.status = PackStatus.ACTIVE
                    else:
                        pack.status = PackStatus.DISABLED
                    self._packs[name] = pack
                    log.info("pack_registered_successfully", pack_name=name, status=pack.status.value)
                    return True
                else:
                    pack.status = PackStatus.ERROR
                    pack.error_message = "Initialization returned False"
                    log.error("pack_initialization_failed", pack_name=name)
                    return False
            except Exception as exc:
                pack.status = PackStatus.ERROR
                pack.error_message = str(exc)
                log.error("pack_registration_exception", pack_name=name, error=str(exc))
                raise

    def unregister(self, pack_name: str) -> bool:
        """Unregister and unload a Knowledge Pack by name."""
        with self._lock:
            if pack_name not in self._packs:
                log.warning("pack_not_found_for_unregister", pack_name=pack_name)
                return False

            pack = self._packs[pack_name]
            try:
                pack.unload()
                pack.status = PackStatus.UNLOADED
            except Exception as exc:
                log.error("pack_unload_failed", pack_name=pack_name, error=str(exc))

            del self._packs[pack_name]
            log.info("pack_unregistered", pack_name=pack_name)
            return True

    def enable(self, pack_name: str) -> bool:
        """Enable a registered Knowledge Pack."""
        with self._lock:
            pack = self.lookup(pack_name)
            if not pack:
                raise KeyError(f"Knowledge Pack '{pack_name}' not found.")

            pack.enable()
            if pack.status in (PackStatus.DISABLED, PackStatus.UNINITIALIZED):
                pack.load()
                pack.status = PackStatus.ACTIVE
            log.info("pack_enabled_in_registry", pack_name=pack_name)
            return True

    def disable(self, pack_name: str) -> bool:
        """Disable a registered Knowledge Pack."""
        with self._lock:
            pack = self.lookup(pack_name)
            if not pack:
                raise KeyError(f"Knowledge Pack '{pack_name}' not found.")

            pack.disable()
            pack.unload()
            pack.status = PackStatus.DISABLED
            log.info("pack_disabled_in_registry", pack_name=pack_name)
            return True

    def reload(self, pack_name: str) -> bool:
        """Reload a Knowledge Pack from disk/memory."""
        with self._lock:
            pack = self.lookup(pack_name)
            if not pack:
                raise KeyError(f"Knowledge Pack '{pack_name}' not found.")

            log.info("reloading_pack", pack_name=pack_name)
            pack.unload()
            pack.initialize()
            if pack.config.enabled:
                pack.load()
                pack.status = PackStatus.ACTIVE
            else:
                pack.status = PackStatus.DISABLED
            return True

    def validate(self, pack_name: str) -> List[str]:
        """Validate a registered Knowledge Pack by name."""
        with self._lock:
            pack = self.lookup(pack_name)
            if not pack:
                return [f"Knowledge Pack '{pack_name}' not registered."]
            return self.validator.validate_pack(pack)

    def list(self) -> List[BaseKnowledgePack]:
        """List all registered Knowledge Packs sorted by priority."""
        with self._lock:
            packs = list(self._packs.values())
            return sorted(packs, key=lambda p: p.metadata.priority)

    def lookup(self, pack_name: str) -> Optional[BaseKnowledgePack]:
        """Lookup a registered Knowledge Pack by slug name."""
        with self._lock:
            return self._packs.get(pack_name)

    def clear(self) -> None:
        """Unload and clear all registered Knowledge Packs."""
        with self._lock:
            for name in list(self._packs.keys()):
                self.unregister(name)
            self._packs.clear()
