"""
GhostRoute — OS Platform Mapper
"""

from __future__ import annotations

from typing import List, Set


class PlatformMapper:
    """
    Standardizes target OS and cloud platforms.
    """

    def normalize_platforms(self, platforms: List[str]) -> List[str]:
        res = set()
        for p in platforms:
            p_clean = str(p).strip().lower()
            if "win" in p_clean:
                res.add("windows")
            elif "linux" in p_clean or "unix" in p_clean:
                res.add("linux")
            elif "mac" in p_clean or "osx" in p_clean:
                res.add("macos")
            elif "aws" in p_clean or "cloudtrail" in p_clean:
                res.add("aws")
            elif "azure" in p_clean or "o365" in p_clean:
                res.add("azure")
            else:
                res.add(p_clean)
        return list(res)
