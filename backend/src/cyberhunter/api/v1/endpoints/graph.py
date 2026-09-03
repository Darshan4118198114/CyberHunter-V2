from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from neo4j import Driver
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.models import User
from cyberhunter.infrastructure.neo4j import get_neo4j_driver
from cyberhunter.schemas.graph import CampaignRead, GraphResult, GraphSyncResult
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.graph_service import GraphService

router = APIRouter()
WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.post(
    "/sync/cases/{case_id}",
    response_model=GraphSyncResult,
    summary="Sync a case to the knowledge graph",
    description="Writes cases, investigations, evidence, and observables into Neo4j.",
)
def sync_case_graph(
    case_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    driver: Driver | None = Depends(get_neo4j_driver),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> GraphSyncResult:
    nodes, relationships = GraphService(db, driver).sync_case(case_id)
    AuditService(db).record(
        actor_id=actor.id,
        action="graph.case_synced",
        resource_type="case",
        resource_id=str(case_id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"nodes": nodes, "relationships": relationships},
    )
    db.commit()
    return GraphSyncResult(
        case_id=str(case_id),
        synced_nodes=nodes,
        synced_relationships=relationships,
    )


@router.get(
    "/cases/{case_id}",
    response_model=GraphResult,
    summary="Explore a case graph",
    description="Returns a Neo4j-backed graph neighborhood for a case.",
)
def case_graph(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    driver: Driver | None = Depends(get_neo4j_driver),
    _: User = Depends(current_user),
) -> GraphResult:
    return GraphService(db, driver).case_graph(case_id)


@router.get(
    "/search",
    response_model=GraphResult,
    summary="Threat hunting graph search",
    description=(
        "Searches the Neo4j knowledge graph with natural filters such as "
        "'ip 10.0.0.5', 'host workstation', or 'case <uuid>'."
    ),
)
def graph_search(
    query: str = Query(min_length=1, max_length=300),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(db_dependency),
    driver: Driver | None = Depends(get_neo4j_driver),
    _: User = Depends(current_user),
) -> GraphResult:
    return GraphService(db, driver).search(query, limit=limit)


@router.get(
    "/campaigns",
    response_model=list[CampaignRead],
    summary="Build campaign view",
    description="Groups cases into campaign candidates using shared graph observables.",
)
def campaigns(
    db: Session = Depends(db_dependency),
    driver: Driver | None = Depends(get_neo4j_driver),
    _: User = Depends(current_user),
) -> list[CampaignRead]:
    return GraphService(db, driver).campaigns()
