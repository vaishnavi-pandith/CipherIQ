"""Backend configuration loaded from environment variables."""

from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings; avoids side effects or network calls at import time."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CipherIQ API"
    app_version: str = "0.1.0"
    api_v1_prefix: str = "/api/v1"

    database_url: str = Field(
        default="postgresql+psycopg://cipheriq:cipheriq@localhost:5432/cipheriq"
    )
    neo4j_uri: str = Field(default="bolt://localhost:7687")
    neo4j_user: str = Field(default="neo4j")
    neo4j_password: str = Field(default="")
    redis_url: str = Field(default="redis://localhost:6379/0")

    object_store_dir: str = Field(default="./data/objectstore")

    auth_issuer: str = Field(default="cipheriq-local")
    auth_audience: str = Field(default="cipheriq-api")
    auth_secret_key: str = Field(
        default="cipheriq-local-dev-secret-key-change-before-prod-32b"
    )
    auth_token_ttl_minutes: int = Field(default=60)

    llm_provider: str = Field(default="gemini")
    llm_model: str = Field(default="gemini-3.5-flash-lite")
    llm_api_key: str = Field(default="")
    embedding_model: str = Field(default="sentence-transformers/all-MiniLM-L6-v2")

    lab_mode: bool = Field(default=True)
    allowed_scan_scope: str = Field(default="127.0.0.1/32,172.28.0.0/16,cyber-range")
    capture_max_bytes: int = Field(default=52_428_800)
    # PEM bundle the active probe trusts when grading server certificates (lab CA). Empty means
    # certificates are graded "unverified" rather than silently trusted.
    probe_trust_bundle: str = Field(default="")
    cors_origins: str = Field(default="http://localhost:5173,http://127.0.0.1:5173")
    # JSON map of endpoint/observer subject to pinned Ed25519 public PEM, provisioned out of band.
    verification_receipt_public_keys: str = Field(default="{}")

    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
