"""
GhostRoute — SigmaHQ Log Source Index Dictionary
==================================================
Indexes rules by category, product, and service descriptors.
"""

from __future__ import annotations

from typing import Dict, List
from knowledge_packs.sigmahq.models import SigmaRule


class LogsourceDictionary:
    """Indexes rules by Logsource attributes for fast detection scope lookups."""

    def __init__(self) -> None:
        self._category_index: Dict[str, List[str]] = {}
        self._product_index: Dict[str, List[str]] = {}
        self._service_index: Dict[str, List[str]] = {}

    def index_rule(self, rule: SigmaRule) -> None:
        rid = rule.id
        ls = rule.logsource
        if ls.category:
            self._category_index.setdefault(ls.category.lower(), []).append(rid)
        if ls.product:
            self._product_index.setdefault(ls.product.lower(), []).append(rid)
        if ls.service:
            self._service_index.setdefault(ls.service.lower(), []).append(rid)

    def get_rules_by_category(self, category: str) -> List[str]:
        return self._category_index.get(category.lower(), [])

    def get_rules_by_product(self, product: str) -> List[str]:
        return self._product_index.get(product.lower(), [])

    def get_rules_by_service(self, service: str) -> List[str]:
        return self._service_index.get(service.lower(), [])
