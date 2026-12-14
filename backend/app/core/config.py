"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    cors_origins: list[str] | str = ["http://localhost:5173", "http://127.0.0.1:5173"]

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
    def parse_cors_origins(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str):
            raw = v.strip()
            if raw.startswith("["):
                import json

                return json.loads(raw)
            return [item.strip() for item in raw.split(",") if item.strip()]
        return v

    @field_validator("database_url", mode="before")
    @classmethod
    def normalize_async_db_url(cls, v: str) -> str:
        if v.startswith("postgres://"):
            return "postgresql+asyncpg://" + v[len("postgres://") :]
        if v.startswith("postgresql://"):
            return "postgresql+asyncpg://" + v[len("postgresql://") :]
        return v

    @field_validator("sync_database_url", mode="before")
    @classmethod
    def normalize_sync_db_url(cls, v: str) -> str:
        if v.startswith("postgres://"):
            return "postgresql+psycopg://" + v[len("postgres://") :]
        if v.startswith("postgresql://"):
            return "postgresql+psycopg://" + v[len("postgresql://") :]
        return v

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
