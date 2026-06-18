"""Application configuration loaded from environment variables."""
import secrets
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

# Placeholder values that must never be used to sign tokens in a live deploy.
# If SECRET_KEY is left at one of these, a strong random key is generated at
# startup instead (see Settings.resolved_secret_key).
_PLACEHOLDER_SECRETS = {
    "CHANGE-ME-IN-PRODUCTION-please-use-a-long-random-string",
    "change-me-to-a-long-random-string",
    "dev-secret-change-me",
    "",
}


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
    # SECURITY: keys come from the environment only — never from user input.
    abuseipdb_api_key: str | None = None
    virustotal_api_key: str | None = None
    otx_api_key: str | None = None

    # Rate limiting
    rate_limit: str = "120/minute"

    # ---- Public-demo hardening (see app/demo.py) ----
    # When true: destructive actions (delete IOC, user admin) are blocked,
    # writes are capped, and the dataset is treated as ephemeral/reseeded.
    demo_mode: bool = False
    # Seed the synthetic sample dataset on startup when the DB is empty.
    seed_on_startup: bool = True
    # Serve the built React app from FastAPI (single-origin deploy).
    serve_frontend: bool = True
    # Absolute/relative path to the built frontend (index.html + assets).
    frontend_dist: str = ""
    # Extra browser origins allowed by CORS (comma-separated env value).
    extra_cors_origins: str = ""

    # Write caps (enforced everywhere; tighter limits apply in demo mode).
    max_total_iocs: int = 5000          # hard ceiling on dataset size
    demo_max_total_iocs: int = 750      # ceiling while in demo mode
    max_import_bytes: int = 2_000_000   # 2 MB upload cap
    max_import_rows: int = 1000
    demo_max_import_rows: int = 50

    @property
    def resolved_secret_key(self) -> str:
        """Return a usable signing key, generating a random one if the
        configured value is a known placeholder. Generated keys are stable
        for the lifetime of the process (tokens stay valid within a boot)."""
        if self.secret_key in _PLACEHOLDER_SECRETS:
            return _RUNTIME_SECRET
        return self.secret_key

    @property
    def cors_origins(self) -> list[str]:
        base = [
            "http://localhost:5173",
            "http://localhost:3000",
            "http://127.0.0.1:5173",
        ]
        extra = [o.strip() for o in self.extra_cors_origins.split(",") if o.strip()]
        return base + extra


# Generated once per process; used only when SECRET_KEY is a placeholder.
_RUNTIME_SECRET = secrets.token_urlsafe(48)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
