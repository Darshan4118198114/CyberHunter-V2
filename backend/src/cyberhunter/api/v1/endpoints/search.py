from uuid import UUID

from elasticsearch import Elasticsearch
from fastapi import APIRouter, Depends, Request
from redis import Redis
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles, settings_dependency
from cyberhunter.core.config import Settings
from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.elasticsearch import get_elasticsearch_client
from cyberhunter.infrastructure.models import Case, User
from cyberhunter.infrastructure.queue import QueueBroker
from cyberhunter.infrastructure.redis import get_redis
from cyberhunter.schemas.enterprise import AdvancedSearchRequest, AdvancedSearchResponse
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.search_service import SearchService

router = APIRouter()
WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.post(
    "",
    response_model=AdvancedSearchResponse,
    summary="Run advanced search",
    description="Searches Elasticsearch across cases, evidence, observations, and IOCs.",
)
def advanced_search(
    payload: AdvancedSearchRequest,
    db: Session = Depends(db_dependency),
    client: Elasticsearch = Depends(get_elasticsearch_client),
    _: User = Depends(current_user),
) -> AdvancedSearchResponse:
    return SearchService(db, client).search(payload)


@router.post(
    "/index/cases/{case_id}",
    response_model=dict[str, int],
    summary="Index a case for advanced search",
    description="Indexes a case and related investigative entities into Elasticsearch.",
)
def index_case(
    case_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    client: Elasticsearch = Depends(get_elasticsearch_client),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> dict[str, int]:
    if settings.embedded_mode:
        if db.get(Case, case_id) is None:
            raise DomainError("Case not found", "The case to index does not exist.", 404)
        result = {"indexed": 0}
    else:
        result = SearchService(db, client).index_case(case_id)
    AuditService(db).record(
        actor_id=actor.id,
        action="search.case_indexed",
        resource_type="case",
        resource_id=str(case_id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata=result,
    )
    db.commit()
    return result


@router.post(
    "/index/cases/{case_id}/queue",
    response_model=dict[str, str],
    summary="Queue case indexing",
    description="Queues case indexing for the background worker through Redis.",
)
def queue_case_index(
    case_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> dict[str, str]:
    if db.get(Case, case_id) is None:
        raise DomainError("Case not found", "The case to index does not exist.", 404)
    if not settings.embedded_mode:
        QueueBroker(redis_client).enqueue_search_index(str(case_id))
    AuditService(db).record(
        actor_id=actor.id,
        action="search.case_index_queued",
        resource_type="case",
        resource_id=str(case_id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={
            "queue": "database_fallback" if settings.embedded_mode else "cyberhunter:jobs"
        },
    )
    db.commit()
    return {
        "status": "not_required" if settings.embedded_mode else "queued",
        "case_id": str(case_id),
    }
