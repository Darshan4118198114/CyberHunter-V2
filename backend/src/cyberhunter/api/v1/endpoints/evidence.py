from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles
from cyberhunter.domain.enums import EvidenceKind, EvidenceStatus, UserRole
from cyberhunter.infrastructure.models import Evidence, EvidenceRelationship, User
from cyberhunter.schemas.cases import (
    EvidenceRead,
    EvidenceRelationshipCreate,
    EvidenceRelationshipRead,
    EvidenceVersionCreate,
)
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.case_service import CaseService

router = APIRouter()
WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.get(
    "",
    response_model=list[EvidenceRead],
    summary="Search evidence",
    description="Searches and filters immutable evidence across cases.",
)
def search_evidence(
    case_id: UUID | None = None,
    query: str | None = Query(default=None, min_length=2, max_length=200),
    kind: EvidenceKind | None = None,
    status_filter: EvidenceStatus | None = Query(default=None, alias="status"),
    tag: str | None = Query(default=None, min_length=1, max_length=80),
    min_confidence: int | None = Query(default=None, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[Evidence]:
    return CaseService(db).search_evidence(
        case_id=case_id,
        query=query,
        kind=kind.value if kind else None,
        status=status_filter.value if status_filter else None,
        tag=tag,
        min_confidence=min_confidence,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{evidence_id}",
    response_model=EvidenceRead,
    summary="Get evidence details",
    description="Returns one immutable evidence object by UUID.",
)
def get_evidence(
    evidence_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> Evidence:
    return CaseService(db).get_evidence(evidence_id)


@router.post(
    "/{evidence_id}/versions",
    response_model=EvidenceRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create an evidence version",
    description="Creates a new immutable version and marks the previous evidence as superseded.",
)
def create_evidence_version(
    evidence_id: UUID,
    payload: EvidenceVersionCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Evidence:
    evidence = CaseService(db).create_evidence_version(evidence_id, payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="evidence.version_created",
        resource_type="evidence",
        resource_id=str(evidence.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"previous_version_id": str(evidence.previous_version_id)},
    )
    db.commit()
    db.refresh(evidence)
    return evidence


@router.post(
    "/{evidence_id}/relationships",
    response_model=EvidenceRelationshipRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create an evidence relationship",
    description="Links two evidence objects with an explainable relationship.",
)
def create_evidence_relationship(
    evidence_id: UUID,
    payload: EvidenceRelationshipCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> EvidenceRelationship:
    relationship = CaseService(db).create_relationship(evidence_id, payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="evidence.relationship_created",
        resource_type="evidence_relationship",
        resource_id=str(relationship.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={
            "source_evidence_id": str(relationship.source_evidence_id),
            "target_evidence_id": str(relationship.target_evidence_id),
        },
    )
    db.commit()
    db.refresh(relationship)
    return relationship
