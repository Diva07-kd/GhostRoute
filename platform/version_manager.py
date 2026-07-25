"""
GhostRoute — Version Manager
==============================
Enforces Semantic Versioning (SemVer 2.0.0) release codes and metadata.
"""

from __future__ import annotations

import re


class VersionManager:
    """
    Parses and increments system release SemVer versions.
    """

    def __init__(self, current: str = "1.0.0") -> None:
        self.major, self.minor, self.patch = self.parse_version(current)

    def get_version(self) -> str:
        """Return the formatted version string."""
        return f"{self.major}.{self.minor}.{self.patch}"

    def parse_version(self, version: str) -> tuple[int, int, int]:
        """Parse string version into major, minor, patch integers."""
        match = re.match(r"^(\d+)\.(\d+)\.(\d+)$", version)
        if not match:
            raise ValueError(f"Invalid SemVer string format: {version}")
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    def increment_major(self) -> None:
        self.major += 1
        self.minor = 0
        self.patch = 0

    def increment_minor(self) -> None:
        self.minor += 1
        self.patch = 0

    def increment_patch(self) -> None:
        self.patch += 1
