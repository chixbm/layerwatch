"""Runtime settings. Every value can be set with an LW_* environment variable."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LW_", secrets_dir=None, extra="ignore")

    env: Literal["development", "production"] = "development"
    database_url: str = "sqlite:///layerwatch.db"
    # Schema owner; only the `migrate` command uses it. Defaults to database_url.
    migration_database_url: str | None = None
    db_pool_size: int = Field(10, ge=1, le=100)

    # Extra secret mixed into API-key hashes, held outside the database.
    key_pepper: str = ""
    # Base64 raw 32-byte Ed25519 private key. Unset: exports are unsigned.
    signing_key: str = ""

    max_body_bytes: int = Field(5 * 1024 * 1024, ge=1024)
    max_batch_records: int = Field(5000, ge=1)
    max_event_age_days: int = Field(30, ge=1)
    max_future_skew_seconds: int = Field(300, ge=0)

    # Per-minute defaults; a tenant row can override the tenant ones.
    key_requests_per_minute: int = Field(300, ge=1)
    tenant_requests_per_minute: int = Field(1200, ge=1)
    tenant_records_per_minute: int = Field(100_000, ge=1)
    max_pending_windows: int = Field(20_000, ge=1)
    auth_failures_per_minute: int = Field(30, ge=1)

    # Public pre-join scan at /check. It looks up addresses at outside registries.
    public_check: bool = True
    scans_per_minute: int = Field(6, ge=1)
    all_scans_per_minute: int = Field(60, ge=1)
    # Set by `layerwatch start`: the visitor sits at this computer, so its public address is theirs.
    local_scan: bool = False

    retention_days: int = Field(30, ge=1)
    alert_retention_days: int = Field(365, ge=1)
    idempotency_ttl_hours: int = Field(48, ge=1)

    rule_set_version: str = "2026.12.1"
    account_rule_set_version: str = "accounts-2026.12.2"
    account_link_retention_days: int = Field(180, ge=1)
    window_grace_seconds: int = Field(30, ge=0)
    worker_debounce_seconds: int = Field(2, ge=0)
    worker_poll_seconds: float = Field(1.0, gt=0)
    worker_lease_seconds: int = Field(120, ge=10)
    worker_max_attempts: int = Field(5, ge=1)
    worker_metrics_port: int = 9101

    @model_validator(mode="after")
    def _production_is_strict(self) -> "Settings":
        if self.env == "production" and len(self.key_pepper) < 32:
            raise ValueError("LW_KEY_PEPPER must be at least 32 characters in production")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
