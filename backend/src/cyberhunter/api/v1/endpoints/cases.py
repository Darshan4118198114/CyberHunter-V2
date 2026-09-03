from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.models import Case, Evidence, Observation, User
from cyberhunter.schemas.cases import (
    CaseAssign,
    CaseClose,
    CaseCreate,
    CaseDetail,
    CaseRead,
    CaseUpdate,
    EvidenceCreate,
    EvidenceRead,
    InvestigationCreate,
    InvestigationRead,
    InvestigationUpdate,
    ObservationCreate,
    ObservationRead,
)
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.case_service import CaseService

router = APIRouter()


WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.get(
    "",
    response_model=list[CaseRead],
    summary="List cases",
    description="Lists investigation cases visible to the authenticated user.",
)
def list_cases(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[Case]:
    return CaseService(db).list_cases(limit=limit, offset=offset)


@router.post(
    "",
    response_model=CaseRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a case",
    description="Creates a new evidence-centric investigation case.",
)
def create_case(
    payload: CaseCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Case:
    service = CaseService(db)
    case = service.create_case(payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="case.created",
        resource_type="case",
        resource_id=str(case.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"severity": case.severity.value},
    )
    db.commit()
    db.refresh(case)
    return case


@router.get(
    "/{case_id}",
    response_model=CaseDetail,
    summary="Get case details",
    description="Returns a case with evidence and investigations.",
)
def get_case(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> Case:
    return CaseService(db).get_case(case_id)


@router.patch(
    "/{case_id}",
    response_model=CaseRead,
    summary="Update a case",
    description="Updates mutable case metadata such as status, title, severity, and description.",
)
def update_case(
    case_id: UUID,
    payload: CaseUpdate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Case:
    case = CaseService(db).update_case(case_id, payload)
    AuditService(db).record(
        actor_id=actor.id,
        action="case.updated",
        resource_type="case",
        resource_id=str(case.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata=payload.model_dump(exclude_unset=True, mode="json"),
    )
    db.commit()
    db.refresh(case)
    return case


@router.post(
    "/{case_id}/assign",
    response_model=CaseRead,
    summary="Assign a case",
    description="Assigns an investigation case to an active platform user.",
)
def assign_case(
    case_id: UUID,
    payload: CaseAssign,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Case:
    case = CaseService(db).assign_case(case_id, payload.assigned_to_id)
    AuditService(db).record(
        actor_id=actor.id,
        action="case.assigned",
        resource_type="case",
        resource_id=str(case.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"assigned_to_id": str(payload.assigned_to_id)},
    )
    db.commit()
    db.refresh(case)
    return case


@router.post(
    "/{case_id}/close",
    response_model=CaseRead,
    summary="Close a case",
    description="Closes an investigation case and records the closure in audit history.",
)
def close_case(
    case_id: UUID,
    payload: CaseClose,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Case:
    case = CaseService(db).close_case(case_id, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="case.closed",
        resource_type="case",
        resource_id=str(case.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"summary": payload.summary},
    )
    db.commit()
    db.refresh(case)
    return case


@router.post(
    "/{case_id}/evidence",
    response_model=EvidenceRead,
    status_code=status.HTTP_201_CREATED,
    summary="Attach immutable evidence",
    description="Creates an immutable evidence object attached to the case.",
)
def add_evidence(
    case_id: UUID,
    payload: EvidenceCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Evidence:
    evidence = CaseService(db).add_evidence(case_id, payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="evidence.created",
        resource_type="evidence",
        resource_id=str(evidence.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"case_id": str(case_id), "kind": evidence.kind.value},
    )
    db.commit()
    db.refresh(evidence)
    return evidence


@router.get(
    "/{case_id}/timeline",
    response_model=list[EvidenceRead | ObservationRead],
    summary="Read case timeline",
    description="Returns evidence and observation records ordered by creation time.",
)
def case_timeline(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[Evidence | Observation]:
    return CaseService(db).list_evidence_timeline(case_id)


@router.post(
    "/{case_id}/observations",
    response_model=ObservationRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create an observation",
    description="Creates an observation derived from analyst work or evidence review.",
)
def add_observation(
    case_id: UUID,
    payload: ObservationCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> object:
    observation = CaseService(db).add_observation(case_id, payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="observation.created",
        resource_type="observation",
        resource_id=str(observation.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"case_id": str(case_id), "type": observation.observation_type.value},
    )
    db.commit()
    db.refresh(observation)
    return observation


@router.post(
    "/{case_id}/investigations",
    response_model=InvestigationRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create an investigation",
    description="Creates an investigation workspace inside a case.",
)
def create_investigation(
    case_id: UUID,
    payload: InvestigationCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> object:
    investigation = CaseService(db).create_investigation(case_id, payload)
    AuditService(db).record(
        actor_id=actor.id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=str(investigation.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"case_id": str(case_id)},
    )
    db.commit()
    db.refresh(investigation)
    return investigation


@router.patch(
    "/investigations/{investigation_id}",
    response_model=InvestigationRead,
    summary="Update an investigation",
    description="Updates investigation status, hypothesis, lead, and findings.",
)
def update_investigation(
    investigation_id: UUID,
    payload: InvestigationUpdate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> object:
    investigation = CaseService(db).update_investigation(investigation_id, payload)
    AuditService(db).record(
        actor_id=actor.id,
        action="investigation.updated",
        resource_type="investigation",
        resource_id=str(investigation.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata=payload.model_dump(exclude_unset=True, mode="json"),
    )
    db.commit()
    db.refresh(investigation)
    return investigation
