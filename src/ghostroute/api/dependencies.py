"""
GhostRoute API — Dependency Injection
========================================
FastAPI dependency providers for DataLoader and DataCache singletons.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request

from ghostroute.api.services.cache import DataCache
from ghostroute.api.services.loader import DataLoader


def get_loader(request: Request) -> DataLoader:
    """Return the application-scoped DataLoader."""
    return request.app.state.loader  # type: ignore[no-any-return]


def get_cache(request: Request) -> DataCache:
    """Return the application-scoped DataCache."""
    return request.app.state.cache  # type: ignore[no-any-return]


LoaderDep = Annotated[DataLoader, Depends(get_loader)]
CacheDep = Annotated[DataCache, Depends(get_cache)]
