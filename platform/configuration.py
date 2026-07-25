"""
GhostRoute — Configuration Management Engine
==============================================
Manages environment profiles, secret lookups, default variables, and config schema validations.
"""

from __future__ import annotations

import os
from typing import Dict, Any, Optional
from pydantic import BaseModel, Field


class ConfigurationProfile(BaseModel):
    """Pydantic model representing active runtime parameters."""

    environment: str = Field(..., description="Active profile (development, testing, production)")
    database_url: str = Field(default="sqlite:///ghostroute.db")
    log_level: str = Field(default="INFO")
    buffer_size: int = Field(default=1000)
    enable_ml: bool = Field(default=True)
    secrets_key: str = Field(default="env://GHOSTROUTE_SECRET")


class ConfigurationManager:
    """
    Manages loading, parsing, and verifying environment settings.
    """

    def __init__(self) -> None:
        self.profiles: Dict[str, ConfigurationProfile] = {}
        self._load_default_profiles()
        self.active_profile_name = "development"

    def _load_default_profiles(self) -> None:
        self.profiles["development"] = ConfigurationProfile(
            environment="development",
            database_url="sqlite:///ghostroute_dev.db",
            log_level="DEBUG",
            buffer_size=100,
            enable_ml=True
        )
        self.profiles["testing"] = ConfigurationProfile(
            environment="testing",
            database_url="sqlite:///:memory:",
            log_level="ERROR",
            buffer_size=10,
            enable_ml=False
        )
        self.profiles["production"] = ConfigurationProfile(
            environment="production",
            database_url="postgresql://db_prod/ghostroute",
            log_level="INFO",
            buffer_size=10000,
            enable_ml=True
        )

    def set_profile(self, name: str) -> None:
        """Switch the active environment profile."""
        if name not in self.profiles:
            raise ValueError(f"Unknown configuration profile: {name}")
        self.active_profile_name = name

    def get_active_config(self) -> ConfigurationProfile:
        """Return the active ConfigurationProfile object."""
        return self.profiles[self.active_profile_name]

    def resolve_secret(self, key_uri: str) -> str:
        """Resolve a secret token using an abstract provider or environment variables."""
        if key_uri.startswith("env://"):
            env_var = key_uri.replace("env://", "")
            return os.environ.get(env_var, "mock-resolved-secret-token")
        return "default-secret"

    def validate_config(self, config: ConfigurationProfile) -> bool:
        """Verify configuration parameters for production readiness."""
        if config.environment == "production":
            # Production validation rules
            if "sqlite" in config.database_url:
                return False
            if config.log_level == "DEBUG":
                return False
        return True
