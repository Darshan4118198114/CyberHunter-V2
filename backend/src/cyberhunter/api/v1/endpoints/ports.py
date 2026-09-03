"""Versioned REST API Endpoints for CyberHunter Port Intelligence Engine."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from cyberhunter.api.deps import (
    current_user,
    db_dependency,
    require_roles,
    settings_dependency,
)
from cyberhunter.core.config import Settings
from cyberhunter.domain.enums import (
    BaselineStatus,
    ExposureLevel,
    PortProtocol,
    RiskLevel,
    UserRole,
)
from cyberhunter.infrastructure.models import PortObservation, User
from cyberhunter.ports.collector import DiscoveredSocket, HostInfo
from cyberhunter.schemas.ports import (
    HostRead,
    PortAlertRead,
    PortBaselineCreate,
    PortBaselineRead,
    PortEventRead,
    PortObservationRead,
    PortOverviewMetrics,
    PortScanResult,
    PortScanSubmitRequest,
)
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.port_service import PortService

router = APIRouter()
WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.get(
    "/overview",
    response_model=PortOverviewMetrics,
    summary="Get port attack surface overview",
    description="Returns aggregated metrics for listening endpoints, risk levels, anomalies, and active alerts.",
)
def get_port_overview(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> PortOverviewMetrics:
    return PortService(db).get_overview_metrics()


@router.get(
    "/hosts",
    response_model=list[HostRead],
    summary="List monitored hosts",
    description="Returns all hosts registered with the CyberHunter Port Intelligence sensor.",
)
def list_monitored_hosts(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[HostRead]:
    return [HostRead.model_validate(h) for h in PortService(db).list_hosts()]


@router.get(
    "",
    response_model=list[PortObservationRead],
    summary="List port observations",
    description="Queries current host-level network exposure endpoints with rich filtering.",
)
def list_ports(
    host_id: UUID | None = None,
    protocol: PortProtocol | None = None,
    exposure: ExposureLevel | None = None,
    risk_level: RiskLevel | None = None,
    baseline_status: BaselineStatus | None = None,
    active_only: bool = True,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[PortObservation]:
    return PortService(db).list_port_observations(
        host_id=host_id,
        protocol=protocol,
        exposure=exposure,
        risk_level=risk_level,
        baseline_status=baseline_status,
        active_only=active_only,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{port_id}",
    response_model=PortObservationRead,
    summary="Get port observation detail",
    description="Retrieves granular socket binding, process lineage, reachability, and risk breakdown.",
)
def get_port_detail(
    port_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> PortObservation:
    return PortService(db).get_port_observation(port_id)


@router.post(
    "/scan",
    response_model=PortScanResult,
    status_code=status.HTTP_200_OK,
    summary="Execute on-demand host port scan",
    description=(
        "Executes a local host discovery scan or processes an external agent port telemetry payload. "
        "Evaluates state transitions, risk scores, and baseline violations."
    ),
)
def trigger_port_scan(
    payload: PortScanSubmitRequest | None = None,
    request: Request = None,  # type: ignore[assignment]
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> PortScanResult:
    service = PortService(db, settings)
    if payload and payload.sockets:
        # Process explicitly provided telemetry
        host_info = HostInfo(
            hostname=payload.hostname or "remote-host",
            os_type=payload.os_type or "unknown",
            os_release=payload.os_release or "unknown",
            ip_addresses=payload.ip_addresses or [],
            role=payload.role,
        )
        discovered_sockets = [
            DiscoveredSocket(
                protocol=s.protocol,
                address=s.address,
                port=s.port,
                ip_version=s.ip_version,
                state=s.state,
                process_id=s.process_id,
                process_name=s.process_name,
                executable_path=s.executable_path,
                process_user=s.process_user,
                parent_process=s.parent_process,
            )
            for s in payload.sockets
        ]
        result = service.process_scan_results(host_info, discovered_sockets, actor=actor)
    else:
        # Perform local host scan
        result = service.execute_local_scan(actor=actor)

    AuditService(db).record(
        actor_id=actor.id,
        action="port_scan.executed",
        resource_type="host",
        resource_id=str(result.host_id),
        request_id=getattr(request.state, "request_id", None) if request else None,
        ip_address=request.client.host if request and request.client else None,
        metadata={
            "hostname": result.hostname,
            "scanned": result.scanned_sockets_count,
            "alerts": result.alerts_generated,
        },
    )
    return result


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------

@router.get(
    "/baselines/all",
    response_model=list[PortBaselineRead],
    summary="List security baselines",
    description="Lists all approved or expected port policy rules across hosts and roles.",
)
def list_baselines(
    host_id: UUID | None = None,
    role: str | None = None,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[PortBaselineRead]:
    return [PortBaselineRead.model_validate(b) for b in PortService(db).list_baselines(host_id=host_id, role=role)]


@router.post(
    "/baselines/create",
    response_model=PortBaselineRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create security baseline rule",
    description="Registers an allowed or denied port policy rule for a specific host, role, or globally.",
)
def create_baseline(
    payload: PortBaselineCreate,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> PortBaselineRead:
    baseline = PortService(db).create_baseline(payload, actor=actor)
    return PortBaselineRead.model_validate(baseline)


@router.delete(
    "/baselines/{baseline_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete security baseline rule",
    description="Removes a baseline expectation rule.",
)
def delete_baseline(
    baseline_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(require_roles(*WRITE_ROLES)),
) -> Response:
    PortService(db).delete_baseline(baseline_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Events & Alerts
# ---------------------------------------------------------------------------

@router.get(
    "/events/all",
    response_model=list[PortEventRead],
    summary="List port change events",
    description="Returns chronological audit trail of port state transitions.",
)
def list_events(
    host_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[PortEventRead]:
    return [PortEventRead.model_validate(e) for e in PortService(db).list_events(host_id=host_id, limit=limit, offset=offset)]


@router.get(
    "/alerts/all",
    response_model=list[PortAlertRead],
    summary="List port alerts",
    description="Lists actionable exposure alerts generated by the baseline comparison engine.",
)
def list_alerts(
    host_id: UUID | None = None,
    unacknowledged_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[PortAlertRead]:
    return [
        PortAlertRead.model_validate(a)
        for a in PortService(db).list_alerts(host_id=host_id, unacknowledged_only=unacknowledged_only, limit=limit, offset=offset)
    ]


@router.patch(
    "/alerts/{alert_id}/acknowledge",
    response_model=PortAlertRead,
    summary="Acknowledge port alert",
    description="Marks a port exposure alert as reviewed by an analyst.",
)
def acknowledge_alert(
    alert_id: UUID,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> PortAlertRead:
    alert = PortService(db).acknowledge_alert(alert_id, actor=actor)
    return PortAlertRead.model_validate(alert)
