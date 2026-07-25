"""
GhostRoute — LOLBAS Providers Package
"""

from __future__ import annotations

from knowledge_packs.lolbas.parser.providers import executables, libraries, scripts

PROVIDERS = {
    "executables": executables.ENTRIES,
    "scripts": scripts.ENTRIES,
    "libraries": libraries.ENTRIES,
}
