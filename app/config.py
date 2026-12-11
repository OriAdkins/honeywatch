from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="HONEYWATCH_", extra="ignore")

    environment: str = "dev"  # "dev" | "prod"
    database_url: str = "sqlite:///./honeywatch.db"
    # If unset, the ingest endpoint is disabled entirely (fail closed).
    ingest_api_key: str | None = None
    # When true the public API labels its data as demo/synthetic.
    demo_mode: bool = False
    # Throwaway demo hosts only: on startup and every hour, DELETE ALL EVENTS and re-seed synthetic
    # data ending "now", so the 24h charts never go stale. Requires demo_mode (checked at startup).
    demo_autoseed: bool = False
    public_rate_limit_per_minute: int = 60

    @property
    def is_prod(self) -> bool:
        return self.environment == "prod"


@lru_cache
def get_settings() -> Settings:
    return Settings()
