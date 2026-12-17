"""Enterprise SOC API endpoints: Command Centre, Live Attacks, Hunting, Attribution, Incidents, Response, Forensics."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles, settings_dependency
from cyberhunter.core.config import Settings
from cyberhunter.domain.enums import (
    AttackCategory,
    DataEnvironment,
    EventClassification,
    IncidentStatus,
    Severity,
    TelemetrySource,
    UserRole,
)
from cyberhunter.infrastructure.models import (
    Incident,
    ResponseAction,
    SavedHuntQuery,
    SecurityEvent,
    User,
)
from cyberhunter.schemas.graph import GraphResult
from cyberhunter.schemas.soc import (
    CommandCentrePostureRead,
    EmergencyStopRequest,
    ForensicIntegrityRead,
    HuntQueryRequest,
    HuntResult,
    IncidentCreate,
    IncidentDetail,
    IncidentNoteCreate,
    IncidentRead,
    IncidentUpdate,
    ProactiveThreatAssessmentRead,
    ProbabilisticAttributionRead,
    ResponseActionDecision,
    ResponseActionRead,
    ResponseActionRequest,
    ResponseActionRollback,
    ResponseControlRead,
    SavedHuntQueryCreate,
    SavedHuntQueryRead,
    SecurityEventIngestRequest,
    SecurityEventIngestResponse,
    SecurityEventRead,
)
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.hunting_and_graph_service import (
    AttackTimelineAndGraphService,
    ProbabilisticAttributionService,
    ThreatHuntingService,
)
from cyberhunter.services.incident_and_response_service import (
    CommandCentreService,
    IncidentService,
    ResponseCentreService,
)
from cyberhunter.services.proactive_detection_service import ProactiveDetectionService
from cyberhunter.services.security_event_service import SecurityEventService

router = APIRouter()
WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)
RESPONDER_ROLES = (UserRole.admin, UserRole.analyst)


# ---------------------------------------------------------------------------
# Command Centre & Proactive Assessment
# ---------------------------------------------------------------------------

@router.get(
    "/posture",
    response_model=CommandCentrePostureRead,
    summary="Read Command Centre security posture",
    description="Returns live backend posture metrics, active incidents, alert counts, source health, and environment breakdowns.",
)
def get_posture(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> CommandCentrePostureRead:
    return CommandCentreService(db).posture()


@router.get(
    "/proactive/assessment",
    response_model=ProactiveThreatAssessmentRead,
    summary="Run proactive threat and anomaly assessment",
    description="Evaluates behavioral anomalies and multi-stage developing intrusion chains with preventive recommendations.",
)
def get_proactive_assessment(
    window_hours: int = Query(default=24, ge=1, le=168),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> ProactiveThreatAssessmentRead:
    return ProactiveDetectionService(db).assess_proactive_threats(window_hours=window_hours)


# ---------------------------------------------------------------------------
# Live Attack Monitoring & Event Ingestion
# ---------------------------------------------------------------------------

@router.get(
    "/events",
    response_model=list[SecurityEventRead],
    summary="List detected security events",
    description="Returns live, historical, simulated, or test security events with filtering and drill-down evidence.",
)
def list_security_events(
    classification: EventClassification | None = None,
    attack_category: AttackCategory | None = None,
    severity: Severity | None = None,
    environment: DataEnvironment | None = None,
    source_type: TelemetrySource | None = None,
    query: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[SecurityEvent]:
    return SecurityEventService(db).list_events(
        classification=classification,
        attack_category=attack_category,
        severity=severity,
        environment=environment,
        source_type=source_type,
        query=query,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/events/ingest",
    response_model=SecurityEventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest telemetry events into live detection pipeline",
    description="Normalizes, deduplicates, scores, correlates into incidents, and broadcasts security events in real time.",
)
def ingest_security_events(
    payload: SecurityEventIngestRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> SecurityEventIngestResponse:
    events, deduplicated, incident_ids, latency_ms = SecurityEventService(db).ingest_events(
        payload.events,
        case_id=payload.case_id,
        environment=payload.environment,
        actor=actor,
    )
    AuditService(db).record(
        actor_id=actor.id,
        action="soc.events_ingested",
        resource_type="security_event",
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={
            "ingested": len(events),
            "deduplicated": deduplicated,
            "environment": payload.environment.value,
        },
    )
    db.commit()
    return SecurityEventIngestResponse(
        ingested_count=len(events),
        deduplicated_count=deduplicated,
        incidents_created_or_updated=incident_ids,
        events=[SecurityEventRead.model_validate(e) for e in events],
        latency_ms=latency_ms,
    )


# ---------------------------------------------------------------------------
# Threat Hunting, Timeline, Attack Graph & Attribution
# ---------------------------------------------------------------------------

@router.post(
    "/hunt",
    response_model=HuntResult,
    summary="Execute structured threat hunt query",
    description="Searches security events across IPs, domains, hashes, users, hosts, processes, dates, and correlates IOCs and incidents.",
)
def run_hunt(
    payload: HuntQueryRequest,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> HuntResult:
    return ThreatHuntingService(db).hunt(payload)


@router.get(
    "/hunt/saved",
    response_model=list[SavedHuntQueryRead],
    summary="List saved hunt queries",
    description="Returns reusable structured threat hunting queries.",
)
def list_saved_hunts(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[SavedHuntQuery]:
    return ThreatHuntingService(db).list_saved_queries()


@router.post(
    "/hunt/saved",
    response_model=SavedHuntQueryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Save a reusable hunt query",
    description="Persists a structured threat hunting query for reuse.",
)
def create_saved_hunt(
    payload: SavedHuntQueryCreate,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> SavedHuntQuery:
    saved = ThreatHuntingService(db).create_saved_query(payload, actor)
    db.commit()
    db.refresh(saved)
    return saved


@router.delete(
    "/hunt/saved/{query_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a saved hunt query",
    description="Deletes a saved threat hunting query.",
)
def delete_saved_hunt(
    query_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(require_roles(*WRITE_ROLES)),
) -> Response:
    ThreatHuntingService(db).delete_saved_query(query_id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/timeline",
    summary="Build correlated attack timeline",
    description="Correlates security events, evidence, observations, port transitions, and response actions chronologically.",
)
def get_attack_timeline(
    incident_id: UUID | None = None,
    case_id: UUID | None = None,
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[dict]:
    return AttackTimelineAndGraphService(db).build_global_or_incident_timeline(
        incident_id=incident_id, case_id=case_id, limit=limit
    )


@router.get(
    "/attack-graph",
    response_model=GraphResult,
    summary="Build evidence-derived attack relationship graph",
    description="Constructs an interactive entity relationship graph from correlated security events and indicators.",
)
def get_attack_graph(
    incident_id: UUID | None = None,
    case_id: UUID | None = None,
    limit: int = Query(default=80, ge=1, le=300),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> GraphResult:
    return AttackTimelineAndGraphService(db).build_attack_graph(
        incident_id=incident_id, case_id=case_id, limit=limit
    )


@router.get(
    "/attribution",
    response_model=ProbabilisticAttributionRead,
    summary="Assess probabilistic threat cluster attribution",
    description="Evaluates TTPs, IOC overlaps, behavioral patterns, contradictions, and alternative hypotheses with explicit uncertainty.",
)
def get_attribution(
    incident_id: UUID | None = None,
    case_id: UUID | None = None,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> ProbabilisticAttributionRead:
    return ProbabilisticAttributionService(db).assess(incident_id=incident_id, case_id=case_id)


# ---------------------------------------------------------------------------
# Incident Management
# ---------------------------------------------------------------------------

@router.get(
    "/incidents",
    response_model=list[IncidentRead],
    summary="List security incidents",
    description="Lists managed security incidents with lifecycle status, severity, and affected assets.",
)
def list_incidents(
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = None,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[Incident]:
    return IncidentService(db).list_incidents(
        status=status_filter, severity=severity, limit=limit, offset=offset
    )


@router.post(
    "/incidents",
    response_model=IncidentRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create security incident",
    description="Creates a persisted security incident with lifecycle tracking.",
)
def create_incident(
    payload: IncidentCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Incident:
    inc = IncidentService(db).create_incident(payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="incident.created",
        resource_type="incident",
        resource_id=str(inc.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"incident_key": inc.incident_key, "severity": inc.severity.value},
    )
    db.commit()
    db.refresh(inc)
    return inc


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentDetail,
    summary="Get incident details",
    description="Returns incident metadata along with linked security events and response actions.",
)
def get_incident(
    incident_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> IncidentDetail:
    return IncidentService(db).get_incident_detail(incident_id)


@router.patch(
    "/incidents/{incident_id}",
    response_model=IncidentRead,
    summary="Update security incident",
    description="Updates incident status (new/investigating/contained/resolved/false_positive), severity, assignment, and resolution details.",
)
def update_incident(
    incident_id: UUID,
    payload: IncidentUpdate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Incident:
    inc = IncidentService(db).update_incident(incident_id, payload)
    AuditService(db).record(
        actor_id=actor.id,
        action="incident.updated",
        resource_type="incident",
        resource_id=str(inc.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata=payload.model_dump(exclude_unset=True, mode="json"),
    )
    db.commit()
    db.refresh(inc)
    return inc


@router.post(
    "/incidents/{incident_id}/notes",
    response_model=IncidentRead,
    summary="Add analyst note to incident",
    description="Appends an attributed investigation note to the incident record.",
)
def add_incident_note(
    incident_id: UUID,
    payload: IncidentNoteCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> Incident:
    inc = IncidentService(db).add_note(incident_id, payload.note, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="incident.note_added",
        resource_type="incident",
        resource_id=str(inc.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(inc)
    return inc


# ---------------------------------------------------------------------------
# Automated Response Centre
# ---------------------------------------------------------------------------

@router.get(
    "/responses",
    response_model=list[ResponseActionRead],
    summary="List defensive response actions",
    description="Lists pending, approved, executed, failed, and rolled-back response actions.",
)
def list_responses(
    incident_id: UUID | None = None,
    limit: int = Query(default=100, ge=1, le=200),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[ResponseAction]:
    return ResponseCentreService(db).list_actions(incident_id=incident_id, limit=limit)


@router.get(
    "/responses/control",
    response_model=ResponseControlRead,
    summary="Read response centre emergency-stop and integration status",
    description="Returns emergency stop state and configured firewall/EDR/notification integration flags.",
)
def get_response_control(
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    _: User = Depends(current_user),
) -> ResponseControlRead:
    return ResponseCentreService(db, settings).get_control_state()


@router.post(
    "/responses/emergency-stop",
    response_model=ResponseControlRead,
    summary="Toggle automated response emergency stop",
    description="Immediately halts or resumes all defensive containment execution.",
)
def set_emergency_stop(
    payload: EmergencyStopRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*RESPONDER_ROLES)),
) -> ResponseControlRead:
    state = ResponseCentreService(db, settings).set_emergency_stop(
        payload.active, payload.reason, actor
    )
    AuditService(db).record(
        actor_id=actor.id,
        action="response.emergency_stop_changed",
        resource_type="response_control",
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"active": payload.active, "reason": payload.reason},
    )
    db.commit()
    return state


@router.post(
    "/responses/request",
    response_model=ResponseActionRead,
    status_code=status.HTTP_201_CREATED,
    summary="Request a defensive response action",
    description="Queues a defensive response action for approval or immediate non-destructive execution.",
)
def request_response_action(
    payload: ResponseActionRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> ResponseAction:
    action = ResponseCentreService(db, settings).request_action(payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="response.requested",
        resource_type="response_action",
        resource_id=str(action.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"action_type": action.action_type.value, "target": action.target},
    )
    db.commit()
    db.refresh(action)
    return action


@router.post(
    "/responses/{action_id}/decide",
    response_model=ResponseActionRead,
    summary="Approve or reject a defensive response action",
    description="Authorized analyst/admin approval workflow for pending response actions.",
)
def decide_response_action(
    action_id: UUID,
    payload: ResponseActionDecision,
    request: Request,
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*RESPONDER_ROLES)),
) -> ResponseAction:
    action = ResponseCentreService(db, settings).decide_action(action_id, payload, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="response.decided",
        resource_type="response_action",
        resource_id=str(action.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"approve": payload.approve, "status": action.status.value},
    )
    db.commit()
    db.refresh(action)
    return action


@router.post(
    "/responses/{action_id}/execute",
    response_model=ResponseActionRead,
    summary="Execute an approved defensive response action",
    description="Executes an approved action via supported local or external adapters and records verification results.",
)
def execute_response_action(
    action_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*RESPONDER_ROLES)),
) -> ResponseAction:
    action = ResponseCentreService(db, settings).execute_action(action_id, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="response.executed",
        resource_type="response_action",
        resource_id=str(action.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"status": action.status.value, "mode": action.execution_mode},
    )
    db.commit()
    db.refresh(action)
    return action


@router.post(
    "/responses/{action_id}/rollback",
    response_model=ResponseActionRead,
    summary="Rollback an executed response action",
    description="Reverts an executed defensive action where supported and logs the rollback trail.",
)
def rollback_response_action(
    action_id: UUID,
    payload: ResponseActionRollback,
    request: Request,
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*RESPONDER_ROLES)),
) -> ResponseAction:
    action = ResponseCentreService(db, settings).rollback_action(action_id, payload.reason, actor)
    AuditService(db).record(
        actor_id=actor.id,
        action="response.rolled_back",
        resource_type="response_action",
        resource_id=str(action.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"reason": payload.reason},
    )
    db.commit()
    db.refresh(action)
    return action


# ---------------------------------------------------------------------------
# Forensic Evidence Workspace
# ---------------------------------------------------------------------------

@router.get(
    "/forensics/evidence",
    response_model=list[ForensicIntegrityRead],
    summary="Verify forensic evidence integrity and provenance",
    description="Computes SHA-256 verification checks over active evidence records and reports auditable access counts.",
)
def list_forensic_evidence(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(db_dependency),
    actor: User = Depends(current_user),
) -> list[ForensicIntegrityRead]:
    items = CommandCentreService(db).verify_forensic_evidence(limit=limit)
    AuditService(db).record(
        actor_id=actor.id,
        action="forensics.integrity_verified",
        resource_type="evidence",
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"checked_count": len(items)},
    )
    db.commit()
    return items
