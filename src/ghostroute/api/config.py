"""
GhostRoute API — Configuration
================================
Pydantic Settings for environment-variable-overridable paths.
"""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    All paths can be overridden via environment variables, e.g.:
        GHOSTROUTE_EVIDENCE_PATH=/data/evidence.jsonl ghostroute serve
    """

    model_config = SettingsConfigDict(env_prefix="GHOSTROUTE_", case_sensitive=False)

    # Artifact paths (relative to CWD when the server starts)
    evidence_path: Path = Path("out/active_evidence.jsonl")
    detections_path: Path = Path("out/active_detections.jsonl")
    graph_path: Path = Path("out/active_graph.json")
    attack_paths_path: Path = Path("out/active_attack_paths.jsonl")
    canonical_path: Path = Path("out/active_canonical.jsonl")

    def model_post_init(self, __context: any) -> None:
        """Resolve fallbacks if default active_* files don't exist yet."""
        fallbacks = [
            ("evidence_path", "out/goad_evidence.jsonl"),
            ("detections_path", "out/goad_detections.jsonl"),
            ("graph_path", "out/goad_graph.json"),
            ("attack_paths_path", "out/goad_attack_paths.jsonl"),
            ("canonical_path", "out/goad_canonical.jsonl"),
        ]
        for attr, fb in fallbacks:
            val = getattr(self, attr)
            if not val.exists():
                fb_path = Path(fb)
                if fb_path.exists():
                    setattr(self, attr, fb_path)


    # Model directory
    models_dir: Path = Path("models")

    # Cache TTL in seconds
    cache_ttl_seconds: int = 300

    # Server
    host: str = "0.0.0.0"
    port: int = 8000
    reload: bool = False

    # API metadata
    api_title: str = "GhostRoute SOC Platform"
    api_version: str = "7.0.0"
    api_description: str = (
        "Production API for the GhostRoute lateral-movement detection and "
        "reconstruction platform. Serves live Phase 1–6 pipeline artifacts "
        "for the analyst dashboard."
    )


# Singleton
_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
