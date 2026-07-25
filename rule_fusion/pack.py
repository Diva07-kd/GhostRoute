"""
GhostRoute — Canonical Rule Fusion Pack Coordinator
======================================================
Unified entry point registering the Rule Fusion pack, running
correlations across vendor rule packs, and exposing query/stats/exporters.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from rule_fusion.models import CanonicalDetection
from rule_fusion.fusion_engine import SemanticFusionEngine
from rule_fusion.query import CanonicalQueryService
from rule_fusion.statistics import FusionStatisticsCalculator
from rule_fusion.validators import CanonicalDetectionValidator
from rule_fusion.export import CanonicalDetectionExporter

log = structlog.get_logger(__name__)


class RuleFusionKnowledgePack(BaseKnowledgePack):
    """
    Rule Fusion Pack managing canonical correlation lifecycles.
    """

    def __init__(
        self,
        metadata: PackMetadata,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata = metadata

        self.engine = SemanticFusionEngine()
        self.validator = CanonicalDetectionValidator()
        self.query_service = CanonicalQueryService(detections=self.engine.canonical_detections)
        self.stats_service = FusionStatisticsCalculator(detections=self.engine.canonical_detections)
        self.exporter = CanonicalDetectionExporter(detections=self.engine.canonical_detections)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("rule_fusion_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        return self.validator.validate_all(self.engine.canonical_detections)

    def execute_fusion(
        self,
        sigma_pack: Optional[Any] = None,
        elastic_pack: Optional[Any] = None,
        splunk_pack: Optional[Any] = None,
        sentinel_pack: Optional[Any] = None,
    ) -> List[CanonicalDetection]:
        """Correlate and fuse rule catalogs from active packs."""
        return self.engine.fuse_rules(
            sigma_pack=sigma_pack,
            elastic_pack=elastic_pack,
            splunk_pack=splunk_pack,
            sentinel_pack=sentinel_pack,
        )

    # Exporters
    def export_json(self, data_type: str = "detections") -> str:
        return self.exporter.export_json(data_type)

    def export_yaml(self, data_type: str = "detections") -> str:
        return self.exporter.export_yaml(data_type)

    def export_csv(self, data_type: str = "detections") -> str:
        return self.exporter.export_csv(data_type)

    def export_markdown(self) -> str:
        return self.exporter.export_markdown()
