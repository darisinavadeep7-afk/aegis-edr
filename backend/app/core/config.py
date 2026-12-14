"""Application configuration loaded from environment variables."""

from functools import lru_cache
import json
import os
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _normalize_pg_url(url: str, driver: str) -> str:
    if url.startswith("postgres://"):
        return f"postgresql+{driver}://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return f"postgresql+{driver}://" + url[len("postgresql://") :]
    if url.startswith("postgresql+asyncpg://") and driver != "asyncpg":
        return f"postgresql+{driver}://" + url[len("postgresql+asyncpg://") :]
    if url.startswith("postgresql+psycopg://") and driver != "psycopg":
        return f"postgresql+{driver}://" + url[len("postgresql+psycopg://") :]
    return url


class Settings(BaseSettings):
    """Centralized configuration for AegisEDR backend."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "AegisEDR"
    app_version: str = "0.1.0"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # Security & JWT
    secret_key: str = Field(
        default="dev-only-insecure-change-before-production-32chars",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    cors_origins: str | list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # Database (defaults to local SQLite in dev if Postgres is not configured)
    database_url: str = "sqlite+aiosqlite:///./aegis_edr.db"
    sync_database_url: str = "sqlite:///./aegis_edr.db"

    # Redis & OpenSearch
    redis_url: str = "redis://localhost:6379/0"
    redis_enabled: bool = False
    opensearch_url: str = "http://localhost:9200"
    opensearch_enabled: bool = False

    # Rate limiting
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60

    # Initial bootstrap tenant & admin (seeded only if DB has zero organizations)
    bootstrap_org_name: str = "Default Security Operations"
    bootstrap_org_slug: str = "default-soc"
    bootstrap_admin_email: str = "admin@aegisedr.example.com"
    bootstrap_admin_password: str = "AegisAdmin!2026"
    bootstrap_enabled: bool = True

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v):
        if isinstance(v, str):
            s = v.strip()
            if s.startswith("["):
                return json.loads(s)
            return [item.strip() for item in s.split(",") if item.strip()]
        return v

    @model_validator(mode="after")
    def normalize_database_urls(self) -> "Settings":
        raw_env_db = os.environ.get("DATABASE_URL")
        if self.database_url.startswith("sqlite") and raw_env_db:
            self.database_url = raw_env_db
        if self.database_url.startswith(("postgres://", "postgresql://", "postgresql+")):
            self.database_url = _normalize_pg_url(self.database_url, "asyncpg")
            self.sync_database_url = _normalize_pg_url(self.database_url, "psycopg")
        return self

    @field_validator("secret_key")
    @classmethod
    def validate_secret_in_prod(cls, v: str, info) -> str:
        env = info.data.get("env", "development")
        if env == "production" and ("CHANGE_ME" in v or "dev-only" in v):
            raise ValueError("AEGIS_SECRET_KEY must be set to a strong secret in production")
        return v


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
