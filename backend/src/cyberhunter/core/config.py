from functools import lru_cache

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CH_", env_file=".env", extra="ignore")

    app_name: str = "CYBERHUNTER"
    app_version: str = "1.0.0"
    environment: str = "development"
    embedded_mode: bool = False
    log_level: str = "INFO"
    database_url: str = Field(default=(
        "postgresql+psycopg://cyberhunter:cyberhunter_dev_password"
        "@postgres:5432/cyberhunter"
    ))
    redis_url: str = Field(default="redis://redis:6379/0")
    elasticsearch_url: str = "http://elasticsearch:9200"
    neo4j_uri: str = "bolt://neo4j:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "cyberhunter_graph_password"
    jwt_secret_key: str = Field(
        default="development-only-secret-change-before-production-64-character-minimum",
        min_length=32,
    )
    jwt_issuer: str = "cyberhunter"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=30, ge=5, le=1440)
    refresh_token_expire_days: int = Field(default=14, ge=1, le=90)
    account_lockout_attempts: int = Field(default=5, ge=3, le=20)
    account_lockout_minutes: int = Field(default=15, ge=1, le=1440)
    password_reset_expire_minutes: int = Field(default=30, ge=5, le=240)
    rate_limit_requests: int = Field(default=120, ge=10, le=10000)
    rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)
    global_rate_limit_requests: int = Field(default=600, ge=10, le=100000)
    global_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)
    cache_ttl_seconds: int = Field(default=300, ge=5, le=86400)
    metrics_enabled: bool = True
    metrics_bearer_token: SecretStr | None = Field(default=None, min_length=32)
    max_upload_bytes: int = Field(default=10_485_760, ge=1024, le=104_857_600)
    cors_origins: list[str] = Field(default_factory=list)
    allow_self_registration: bool = True
    first_superuser_email: str | None = None
    first_superuser_password: str | None = Field(default=None, min_length=12)
    port_monitor_enabled: bool = True
    port_monitor_interval_seconds: int = Field(default=30, ge=5, le=86400)
    port_monitor_tcp: bool = True
    port_monitor_udp: bool = True
    port_monitor_ipv4: bool = True
    port_monitor_ipv6: bool = True
    port_monitor_process_mapping: bool = True
    port_monitor_service_identification: bool = True
    port_monitor_baseline_detection: bool = True
    port_monitor_risk_scoring: bool = True
    port_monitor_alerting: bool = True
    port_monitor_alert_cooldown_seconds: int = Field(default=3600, ge=10, le=604800)
    port_monitor_auto_baseline_initial_scan: bool = True
    auto_detect_on_ingestion: bool = True
    abuseipdb_api_key: SecretStr | None = None
    virustotal_api_key: SecretStr | None = None
    otx_api_key: SecretStr | None = None
    misp_url: str | None = None
    misp_api_key: SecretStr | None = None
    opencti_url: str | None = None
    opencti_api_key: SecretStr | None = None
    ti_cache_ttl_seconds: int = Field(default=3600, ge=60, le=604800)
    ti_request_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    firewall_webhook_url: str | None = None
    firewall_api_token: SecretStr | None = None
    edr_webhook_url: str | None = None
    edr_api_token: SecretStr | None = None
    notification_webhook_url: str | None = None


    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    @model_validator(mode="after")
    def reject_development_secret_in_production(self) -> "Settings":
        if "*" in self.cors_origins:
            raise ValueError("Wildcard CORS origins are not allowed with authenticated requests.")
        if self.is_production and self.jwt_secret_key.startswith("development-only-secret"):
            raise ValueError(
                "CH_JWT_SECRET_KEY must be set to a strong unique value in production."
            )
        if self.is_production and self.allow_self_registration:
            raise ValueError("CH_ALLOW_SELF_REGISTRATION must be false in production.")
        if self.is_production and self.metrics_enabled and self.metrics_bearer_token is None:
            raise ValueError("CH_METRICS_BEARER_TOKEN is required when metrics are enabled.")
        if self.is_production and "cyberhunter_dev_password" in self.database_url:
            raise ValueError("A unique CH_DATABASE_URL credential is required in production.")
        if self.is_production and self.neo4j_password == "cyberhunter_graph_password":
            raise ValueError("A unique CH_NEO4J_PASSWORD is required in production.")
        if self.is_production and self.embedded_mode:
            raise ValueError("CH_EMBEDDED_MODE is restricted to development environments.")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
