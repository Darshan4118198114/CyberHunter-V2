from fastapi import APIRouter, Depends, Query
from redis import Redis
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles, settings_dependency
from cyberhunter.core.cache import Cache, cache_key
from cyberhunter.core.config import Settings
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.models import User
from cyberhunter.infrastructure.redis import get_redis
from cyberhunter.schemas.enterprise import (
    AuditEventRead,
    PluginRecord,
    RoleDashboard,
    RuntimeConfiguration,
)
from cyberhunter.services.enterprise_service import EnterpriseService

router = APIRouter()


@router.get(
    "/plugins",
    response_model=list[PluginRecord],
    summary="List platform plugins",
    description="Lists ingestion, intelligence, assistant, and search plugins with status.",
)
def list_plugins(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[PluginRecord]:
    return EnterpriseService(db).plugins()


@router.get(
    "/configuration",
    response_model=RuntimeConfiguration,
    summary="Read runtime configuration",
    description="Returns safe, non-secret runtime configuration for administrators.",
)
def runtime_configuration(
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    _: User = Depends(require_roles(UserRole.admin)),
) -> dict:
    return EnterpriseService(db).runtime_configuration(settings)


@router.get(
    "/dashboard",
    response_model=RoleDashboard,
    summary="Read role based dashboard",
    description="Returns dashboard metrics and work queues tailored to the caller role.",
)
def role_dashboard(
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(current_user),
) -> RoleDashboard:
    cache = Cache(redis_client, settings.cache_ttl_seconds)
    key = cache_key("dashboard", actor.role.value, actor.id)
    cached = cache.get_json(key)
    if isinstance(cached, dict):
        return RoleDashboard.model_validate(cached)
    dashboard = EnterpriseService(db).dashboard(actor)
    cache.set_json(key, dashboard.model_dump(mode="json"))
    return dashboard


@router.get(
    "/audit",
    response_model=list[AuditEventRead],
    summary="Read audit trail",
    description="Returns recent security and investigation audit events for administrators.",
)
def audit_events(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(db_dependency),
    _: User = Depends(require_roles(UserRole.admin)),
) -> list:
    return EnterpriseService(db).audit_events(limit)
