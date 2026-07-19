"""
GhostRoute — Configuration
============================
Centralised configuration for paths, logging, and output format.
Settings can be overridden via environment variables prefixed with GHOSTROUTE_.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

import structlog


@dataclass
class GhostRouteConfig:
    """
    Runtime configuration for GhostRoute.

    All defaults are sensible for local development. Override via env vars
    or by constructing the object with custom values.
    """

    output_dir: Path = field(default_factory=lambda: Path("output"))
    """Default output directory for JSONL files."""

    log_level: str = field(default_factory=lambda: os.environ.get("GHOSTROUTE_LOG_LEVEL", "INFO"))
    """Logging verbosity. Set GHOSTROUTE_LOG_LEVEL=DEBUG for verbose output."""

    pretty_logs: bool = field(
        default_factory=lambda: os.environ.get("GHOSTROUTE_PRETTY_LOGS", "1") == "1"
    )
    """If True, emit human-readable logs. If False, emit JSON logs (for SIEM ingestion)."""

    max_errors_before_abort: int = field(
        default_factory=lambda: int(os.environ.get("GHOSTROUTE_MAX_ERRORS", "0"))
    )
    """
    Maximum number of parse errors before aborting the run.
    0 = never abort (default — skip and continue).
    """


def configure_logging(config: GhostRouteConfig | None = None) -> None:
    """
    Set up structlog with either pretty (dev) or JSON (prod) rendering.

    Call once at application startup (cli.py or pipeline entry points).
    """
    if config is None:
        config = GhostRouteConfig()

    level = getattr(logging, config.log_level.upper(), logging.INFO)

    def add_logger_name(logger, method_name, event_dict):
        if hasattr(logger, "name"):
            event_dict["logger"] = logger.name
        return event_dict

    shared_processors: list[structlog.types.Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
    ]

    if config.pretty_logs:
        renderer: structlog.types.Processor = structlog.dev.ConsoleRenderer()
    else:
        renderer = structlog.processors.JSONRenderer()

    structlog.configure(
        processors=shared_processors + [renderer],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Also configure stdlib logging so libraries that use it are captured
    logging.basicConfig(
        format="%(message)s",
        level=level,
        handlers=[logging.StreamHandler()],
    )


# Module-level default config (can be replaced by CLI before use)
default_config = GhostRouteConfig()
