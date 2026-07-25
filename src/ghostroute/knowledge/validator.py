"""
GhostRoute — Knowledge Pack Validation Module
================================================
Validates Knowledge Pack metadata schemas, required files, dependencies,
semantic versions, and runtime configuration settings.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackMetadata, SemanticVersion

log = structlog.get_logger(__name__)


class KnowledgePackValidator:
    """
    Validator engine for checking Knowledge Pack integrity, schema version,
    and dependency resolutions.
    """

    SUPPORTED_SCHEMA_VERSIONS = ["1.0.0", "1.1.0"]

    def validate_pack(self, pack: BaseKnowledgePack) -> List[str]:
        """
        Perform complete validation of a Knowledge Pack instance.
        Returns a list of error string messages (empty list if 100% valid).
        """
        errors: List[str] = []

        # 1. Validate Metadata Presence
        try:
            metadata = pack.metadata
            if not metadata:
                errors.append("Pack returned null metadata.")
                return errors
        except Exception as exc:
            errors.append(f"Failed to access metadata: {exc}")
            return errors

        # 2. Validate Metadata Fields
        errors.extend(self._validate_metadata_fields(metadata))

        # 3. Validate File Structure (if pack_dir is set)
        if pack.pack_dir:
            errors.extend(self._validate_directory_structure(pack.pack_dir))

        # 4. Validate Pack Internal Content Contract
        try:
            content_errors = pack.validate_contents()
            if content_errors:
                errors.extend(content_errors)
        except Exception as exc:
            errors.append(f"Content validation raised exception: {exc}")

        if errors:
            log.warning("pack_validation_failed", pack_name=metadata.name, errors=errors)
        else:
            log.info("pack_validation_passed", pack_name=metadata.name)

        return errors

    def _validate_metadata_fields(self, metadata: PackMetadata) -> List[str]:
        errors: List[str] = []

        if not metadata.name or not metadata.name.strip():
            errors.append("Pack name cannot be empty.")
        elif not metadata.name.isidentifier() and not metadata.name.replace("-", "_").isidentifier():
            errors.append(f"Invalid pack name slug format: '{metadata.name}'")

        if not metadata.title or not metadata.title.strip():
            errors.append("Pack title cannot be empty.")

        # Validate Semantic Version
        try:
            SemanticVersion.parse(metadata.version)
        except ValueError as exc:
            errors.append(f"Invalid pack version format: {exc}")

        # Validate Schema Version
        if metadata.schema_version not in self.SUPPORTED_SCHEMA_VERSIONS:
            errors.append(
                f"Unsupported schema version '{metadata.schema_version}'. Supported: {self.SUPPORTED_SCHEMA_VERSIONS}"
            )

        return errors

    def _validate_directory_structure(self, pack_dir: Path) -> List[str]:
        errors: List[str] = []

        if not pack_dir.exists() or not pack_dir.is_dir():
            errors.append(f"Pack directory does not exist or is not a directory: {pack_dir}")
            return errors

        manifest_json = pack_dir / "pack.json"
        manifest_yaml = pack_dir / "pack.yaml"

        if not manifest_json.exists() and not manifest_yaml.exists():
            errors.append(f"Pack directory missing manifest file ('pack.json' or 'pack.yaml'): {pack_dir}")

        return errors

    def check_dependencies(
        self,
        metadata: PackMetadata,
        available_packs: List[str],
    ) -> List[str]:
        """Verify that all required pack dependencies are currently registered."""
        missing: List[str] = []
        for dep in metadata.dependencies:
            if dep not in available_packs:
                missing.append(dep)
        return missing
