"""
GhostRoute — Knowledge Pack Data Models
=========================================
Pydantic data models representing metadata, status, state, configuration,
and semantic versions for modular Knowledge Packs.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, List, Optional
from pydantic import BaseModel, Field


class PackStatus(str, Enum):
    """Lifecycle status of a Knowledge Pack."""

    UNINITIALIZED = "uninitialized"
    LOADING = "loading"
    ACTIVE = "active"
    DISABLED = "disabled"
    ERROR = "error"
    UNLOADED = "unloaded"


class SemanticVersion(BaseModel):
    """Semantic versioning representation (MAJOR.MINOR.PATCH)."""

    major: int = 1
    minor: int = 0
    patch: int = 0

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @classmethod
    def parse(cls, version_str: str) -> SemanticVersion:
        """Parse a version string like '1.2.3' into a SemanticVersion object."""
        parts = version_str.strip().lstrip("v").split(".")
        if len(parts) != 3 or not all(p.isdigit() for p in parts):
            raise ValueError(f"Invalid semantic version string: {version_str!r}")
        return cls(major=int(parts[0]), minor=int(parts[1]), patch=int(parts[2]))

    def is_compatible_with(self, required_version: SemanticVersion) -> bool:
        """Check MAJOR version compatibility."""
        return self.major == required_version.major and self >= required_version

    def __ge__(self, other: SemanticVersion) -> bool:
        return (self.major, self.minor, self.patch) >= (other.major, other.minor, other.patch)

    def __gt__(self, other: SemanticVersion) -> bool:
        return (self.major, self.minor, self.patch) > (other.major, other.minor, other.patch)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemanticVersion):
            return False
        return (self.major, self.minor, self.patch) == (other.major, other.minor, other.patch)


class PackMetadata(BaseModel):
    """
    Metadata representation for a Knowledge Pack.
    Contains complete provenance, license, supported platforms, and target ATT&CK scope.
    """

    name: str = Field(..., description="Unique slug name of the knowledge pack")
    title: str = Field(..., description="Human-readable title of the knowledge pack")
    description: str = Field(..., description="Detailed description of the knowledge scope")
    version: str = Field(default="1.0.0", description="Semantic version string")
    author: str = Field(default="GhostRoute Team", description="Author or organization")
    source_url: Optional[str] = Field(default=None, description="Official repository or documentation URL")
    license: str = Field(default="MIT", description="License identifier")
    created_date: str = Field(default="2026-01-01", description="Creation date ISO string")
    updated_date: str = Field(default="2026-01-01", description="Last updated date ISO string")
    
    supported_platforms: List[str] = Field(
        default_factory=lambda: ["windows"],
        description="Target operating platforms (e.g. windows, linux, macos, cloud)",
    )
    supported_log_types: List[str] = Field(
        default_factory=lambda: ["evtx", "sysmon", "json"],
        description="Supported log types (e.g. evtx, sysmon, syslog, cloudtrail)",
    )
    supported_tactics: List[str] = Field(
        default_factory=list,
        description="MITRE ATT&CK tactics supported by this pack",
    )
    supported_techniques: List[str] = Field(
        default_factory=list,
        description="MITRE ATT&CK technique IDs supported by this pack",
    )
    supported_data_sources: List[str] = Field(
        default_factory=list,
        description="Target ATT&CK Data Components / Sources",
    )
    dependencies: List[str] = Field(
        default_factory=list,
        description="List of dependent pack names required prior to loading",
    )
    priority: int = Field(default=100, description="Loading priority (lower numbers load first)")
    schema_version: str = Field(default="1.0.0", description="Knowledge Pack schema format version")


class PackConfig(BaseModel):
    """Runtime configuration settings for a Knowledge Pack."""

    enabled: bool = Field(default=True, description="Whether the pack is active and enabled")
    auto_update: bool = Field(default=False, description="Whether auto-update checks are allowed")
    version_pin: Optional[str] = Field(default=None, description="Pinned target version string")
    read_only: bool = Field(default=True, description="Enforce read-only status preventing on-disk mutations")
    extra_options: dict[str, Any] = Field(default_factory=dict, description="Pack-specific custom options")
