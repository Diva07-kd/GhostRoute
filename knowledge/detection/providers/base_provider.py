"""
GhostRoute — Base Provider Interface
"""

from __future__ import annotations

import abc
from typing import Dict, Any, List


class BaseProvider(abc.ABC):
    """
    Abstract base provider defining fetch and version checker interfaces.
    """

    @abc.abstractmethod
    def fetch_rules(self, force: bool = False) -> List[Dict[str, Any]]:
        """
        Retrieves rules from source or local cache.
        """
        pass

    @abc.abstractmethod
    def get_version(self) -> str:
        """
        Calculates SHA-256 hash or version tag of current rule repository state.
        """
        pass
