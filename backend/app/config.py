"""Application configuration loaded from environment variables."""
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "ThreatLens"
    environment: str = "development"

    # Database: defaults to local SQLite so the project runs with zero setup.
    database_url: str = "sqlite:///./threatlens.db"

    # Auth
    secret_key: str = "CHANGE-ME-IN-PRODUCTION-please-use-a-long-random-string"
    access_token_expire_minutes: int = 60
    algorithm: str = "HS256"

    # Default seeded admin (demo only)
    admin_username: str = "admin"
    admin_password: str = "admin123"
    admin_email: str = "admin@threatlens.io"

    # Optional live threat-feed API keys. If unset, ThreatLens uses the
    # deterministic mock enrichment provider so the app works offline.
    abuseipdb_api_key: str | None = None
    virustotal_api_key: str | None = None
    otx_api_key: str | None = None

    # Rate limiting
    rate_limit: str = "120/minute"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
