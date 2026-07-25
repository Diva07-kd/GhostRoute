from __future__ import annotations

import sys
import importlib
from pathlib import Path

# 1. Resolve shadowing of python's standard platform library
workspace_root = str(Path(__file__).parent.parent)
platform_dir = str(Path(__file__).parent)

# Temporarily pop standard module caching to force clean standard library loading
local_platform_module = sys.modules.pop("platform", None)

# Temporarily remove local directories from search path
removed_paths = []
for p in list(sys.path):
    if p == workspace_root or p == platform_dir or p == "":
        removed_paths.append(p)
        sys.path.remove(p)

# Import the authentic standard library platform module
std_platform = importlib.import_module("platform")

# Restore search paths
for p in reversed(removed_paths):
    sys.path.insert(0, p)

# Restore local platform package module to sys.modules
if local_platform_module is not None:
    sys.modules["platform"] = local_platform_module
else:
    # If this is the initial load, sys.modules["platform"] will point to this module
    sys.modules["platform"] = sys.modules.get(__name__)

# Inject standard library functions into our local namespace
globals().update({k: v for k, v in std_platform.__dict__.items() if not k.startswith("__")})

# 2. Add platform/ directory to sys.path for local top-level module resolution
if platform_dir not in sys.path:
    sys.path.insert(0, platform_dir)

from pack import PlatformReadinessKnowledgePack

__all__ = ["PlatformReadinessKnowledgePack"]
