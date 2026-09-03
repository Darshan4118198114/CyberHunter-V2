from fastapi import APIRouter, Depends
from redis import Redis
from sqlalchemy import text
from sqlalchemy.orm import Session

from cyberhunter.api.deps import db_dependency
from cyberhunter.core.config import get_settings
from cyberhunter.infrastructure.redis import get_redis
from cyberhunter.schemas.health import HealthResponse

router = APIRouter()


@router.get(
    "/live",
    response_model=HealthResponse,
    summary="Liveness probe",
    description="Returns API process liveness for container health checks.",
)
def live() -> HealthResponse:
    return HealthResponse(
        status="ok",
        service="cyberhunter-api",
        checks={"version": get_settings().app_version},
    )


@router.get(
    "/ready",
    response_model=HealthResponse,
    summary="Readiness probe",
    description="Verifies required runtime dependencies such as PostgreSQL and Redis.",
)
def ready(
    db: Session = Depends(db_dependency), redis_client: Redis = Depends(get_redis)
) -> HealthResponse:
    settings = get_settings()
    checks: dict[str, str] = {}
    db.execute(text("SELECT 1"))
    checks["database"] = "embedded_sqlite" if settings.embedded_mode else "postgres_ok"
    checks["postgres"] = "embedded_sqlite" if settings.embedded_mode else "ok"
    redis_client.ping()
    checks["cache"] = "embedded_memory" if settings.embedded_mode else "redis_ok"
    checks["redis"] = "embedded_memory" if settings.embedded_mode else "ok"
    checks["search"] = (
        "database_fallback"
        if settings.embedded_mode
        else ("elasticsearch_configured" if settings.elasticsearch_url else "disabled")
    )
    checks["graph"] = "database_fallback" if settings.embedded_mode else "neo4j_configured"
    return HealthResponse(status="ok", service="cyberhunter-api", checks=checks)
