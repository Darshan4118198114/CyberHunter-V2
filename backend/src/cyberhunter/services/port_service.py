"""Port Intelligence Business Service.

Orchestrates continuous port discovery, baseline comparison, risk evaluation,
alert deduplication, database state persistence, and CyberHunter detection correlation.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cyberhunter.core.config import Settings, get_settings
from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import (
    BaselineStatus,
    ExposureLevel,
    PortProtocol,
    PortState,
    RiskLevel,
)
from cyberhunter.infrastructure.models import (
    Host,
    PortAlert,
    PortBaseline,
    PortEvent,
    PortObservation,
    User,
)
from cyberhunter.ports.alerts import AlertDeduplicator
from cyberhunter.ports.baseline import BaselineEngine, BaselineRule
from cyberhunter.ports.collector import (
    DiscoveredSocket,
    HostInfo,
    get_port_monitor,
)
from cyberhunter.ports.exposure import classify_exposure
from cyberhunter.ports.risk import RiskEngine
from cyberhunter.ports.service_mapper import ProcessServiceMapper, ServiceIdentity
from cyberhunter.schemas.ports import (
    PortBaselineCreate,
    PortOverviewMetrics,
    PortScanResult,
)

logger = logging.getLogger(__name__)

# Global alert deduplicator instance with 1-hour cooldown default
global_deduplicator = AlertDeduplicator(cooldown_seconds=3600)


class PortService:
    """Core business service for host port intelligence operations."""

    def __init__(self, db: Session, settings: Settings | None = None):
        self.db = db
        self.settings = settings or get_settings()
        self.service_mapper = ProcessServiceMapper()
        self.baseline_engine = BaselineEngine()
        self.risk_engine = RiskEngine()
        self.deduplicator = global_deduplicator

    # -----------------------------------------------------------------------
    # Host Management
    # -----------------------------------------------------------------------

    def get_or_create_host(
        self,
        hostname: str,
        os_type: str = "unknown",
        os_release: str = "unknown",
        ip_addresses: list[str] | None = None,
        role: str | None = None,
    ) -> Host:
        hostname_clean = hostname.strip()
        host = self.db.scalar(select(Host).where(Host.hostname == hostname_clean))
        if host is None:
            host = Host(
                hostname=hostname_clean,
                os_type=os_type,
                os_release=os_release,
                ip_addresses=ip_addresses or [],
                role=role,
                agent_version=self.settings.app_version,
            )
            self.db.add(host)
            self.db.flush()
        else:
            host.os_type = os_type or host.os_type
            host.os_release = os_release or host.os_release
            if ip_addresses:
                host.ip_addresses = sorted(set(host.ip_addresses + ip_addresses))
            if role:
                host.role = role
            host.last_seen_at = datetime.now(UTC)
            self.db.flush()
        return host

    def list_hosts(self) -> list[Host]:
        return list(self.db.scalars(select(Host).order_by(Host.hostname)))

    def get_host(self, host_id: UUID) -> Host:
        host = self.db.get(Host, host_id)
        if host is None:
            raise DomainError("Host not found", "The requested host record does not exist.", 404)
        return host

    # -----------------------------------------------------------------------
    # Port Observations & Overview
    # -----------------------------------------------------------------------

    def list_port_observations(
        self,
        host_id: UUID | None = None,
        protocol: PortProtocol | None = None,
        exposure: ExposureLevel | None = None,
        risk_level: RiskLevel | None = None,
        baseline_status: BaselineStatus | None = None,
        active_only: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> list[PortObservation]:
        stmt = select(PortObservation)
        if host_id:
            stmt = stmt.where(PortObservation.host_id == host_id)
        if protocol:
            stmt = stmt.where(PortObservation.protocol == protocol)
        if exposure:
            stmt = stmt.where(PortObservation.exposure == exposure)
        if risk_level:
            stmt = stmt.where(PortObservation.risk_level == risk_level)
        if baseline_status:
            stmt = stmt.where(PortObservation.baseline_status == baseline_status)
        if active_only:
            stmt = stmt.where(PortObservation.is_active.is_(True))

        stmt = stmt.order_by(PortObservation.risk_score.desc(), PortObservation.port.asc())
        return list(self.db.scalars(stmt.limit(limit).offset(offset)))

    def get_port_observation(self, port_id: UUID) -> PortObservation:
        obs = self.db.get(PortObservation, port_id)
        if obs is None:
            raise DomainError("Port observation not found", "The port record does not exist.", 404)
        return obs

    def get_overview_metrics(self) -> PortOverviewMetrics:
        total_hosts = self.db.scalar(select(func.count(Host.id))) or 0
        total_ports = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(PortObservation.is_active.is_(True))
            )
            or 0
        )
        tcp_ports = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.protocol == PortProtocol.tcp,
                )
            )
            or 0
        )
        udp_ports = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.protocol == PortProtocol.udp,
                )
            )
            or 0
        )

        day_ago = datetime.now(UTC) - timedelta(hours=24)
        new_ports_24h = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.first_seen_at >= day_ago,
                )
            )
            or 0
        )

        unexpected_ports = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.baseline_status.in_(
                        [BaselineStatus.unexpected, BaselineStatus.violation]
                    ),
                )
            )
            or 0
        )

        high_risk_ports = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.risk_level == RiskLevel.high,
                )
            )
            or 0
        )

        critical_risk_ports = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.risk_level == RiskLevel.critical,
                )
            )
            or 0
        )

        unknown_services = (
            self.db.scalar(
                select(func.count(PortObservation.id)).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.service_name.in_(["UNKNOWN", ""]),
                )
            )
            or 0
        )

        unacknowledged_alerts = (
            self.db.scalar(
                select(func.count(PortAlert.id)).where(PortAlert.is_acknowledged.is_(False))
            )
            or 0
        )

        return PortOverviewMetrics(
            total_hosts=total_hosts,
            total_listening_ports=total_ports,
            tcp_ports=tcp_ports,
            udp_ports=udp_ports,
            new_ports_24h=new_ports_24h,
            unexpected_ports=unexpected_ports,
            high_risk_ports=high_risk_ports,
            critical_risk_ports=critical_risk_ports,
            unknown_services=unknown_services,
            unacknowledged_alerts=unacknowledged_alerts,
        )

    # -----------------------------------------------------------------------
    # Port Scanning & Telemetry Ingestion
    # -----------------------------------------------------------------------

    def execute_local_scan(self, actor: User | None = None) -> PortScanResult:
        """Executes a local host port discovery scan and processes intelligence."""
        monitor = get_port_monitor()
        host_info = monitor.get_host_info()
        discovered = monitor.discover_ports(
            tcp=self.settings.port_monitor_tcp,
            udp=self.settings.port_monitor_udp,
            ipv4=self.settings.port_monitor_ipv4,
            ipv6=self.settings.port_monitor_ipv6,
        )
        return self.process_scan_results(host_info, discovered, actor=actor)

    def process_scan_results(
        self,
        host_info: HostInfo,
        sockets: list[DiscoveredSocket],
        actor: User | None = None,
    ) -> PortScanResult:
        """Processes discovered sockets for a host through the intelligence pipeline."""
        host = self.get_or_create_host(
            hostname=host_info.hostname,
            os_type=host_info.os_type,
            os_release=host_info.os_release,
            ip_addresses=host_info.ip_addresses,
            role=host_info.role,
        )

        # Load baselines for this host or role
        baseline_rules = self._load_baseline_rules(host)

        # Identify all services
        service_map: dict[tuple[PortProtocol, str, int], ServiceIdentity] = {}
        for sock in sockets:
            svc = self.service_mapper.identify_service(
                protocol=sock.protocol,
                port=sock.port,
                process_name=sock.process_name,
                executable_path=sock.executable_path,
            )
            service_map[(sock.protocol, sock.address, sock.port)] = svc

        # Load previous active observations for this host
        previous_observations = list(
            self.db.scalars(
                select(PortObservation).where(
                    PortObservation.host_id == host.id,
                    PortObservation.is_active.is_(True),
                )
            )
        )

        # Initial Auto-Baseline: If host has zero prior baselines and setting enabled, seed them
        if not baseline_rules and self.settings.port_monitor_auto_baseline_initial_scan and not previous_observations:
            for sock in sockets:
                svc_lookup = service_map.get((sock.protocol, sock.address, sock.port))
                auto_rule = PortBaseline(
                    host_id=host.id,
                    protocol=sock.protocol,
                    port=sock.port,
                    address_pattern=sock.address,
                    process_name_pattern=sock.process_name if sock.process_name != "UNKNOWN" else "*",
                    service_name=svc_lookup.service_name if svc_lookup else "UNKNOWN",
                    is_allowed=True,
                    description="Automatically approved during initial host enrollment",
                    created_by_id=actor.id if actor else None,
                )
                self.db.add(auto_rule)
            self.db.flush()
            baseline_rules = self._load_baseline_rules(host)

        # Run State Diffing
        diff = self.baseline_engine.diff_host_state(
            current_sockets=sockets,
            previous_observations=previous_observations,
            service_map=service_map,
            baselines=baseline_rules,
        )

        # 1. Process New Sockets
        new_obs_list: list[PortObservation] = []
        for sock, service, baseline_status in diff.new_sockets:
            exposure = classify_exposure(sock.address)
            risk = self.risk_engine.evaluate_risk(
                sock=sock,
                service=service,
                exposure=exposure,
                baseline_status=baseline_status,
                is_new_port=True,
            )
            obs = PortObservation(
                host_id=host.id,
                protocol=sock.protocol,
                address=sock.address,
                port=sock.port,
                ip_version=sock.ip_version,
                state=sock.state,
                process_id=sock.process_id,
                process_name=sock.process_name,
                executable_path=sock.executable_path,
                process_user=sock.process_user,
                parent_process=sock.parent_process,
                service_name=service.service_name,
                service_confidence=service.confidence,
                service_version=service.version,
                exposure=exposure,
                risk_level=risk.risk_level,
                risk_score=risk.risk_score,
                risk_reasons=risk.reasons,
                baseline_status=baseline_status,
                is_active=True,
            )
            self.db.add(obs)
            new_obs_list.append(obs)

        # 2. Process Changed Sockets
        for prev_obs, sock, service, _, baseline_status in diff.changed_sockets:
            exposure = classify_exposure(sock.address)
            risk = self.risk_engine.evaluate_risk(
                sock=sock,
                service=service,
                exposure=exposure,
                baseline_status=baseline_status,
                is_new_port=False,
            )
            prev_obs.address = sock.address
            prev_obs.process_id = sock.process_id
            prev_obs.process_name = sock.process_name
            prev_obs.executable_path = sock.executable_path or prev_obs.executable_path
            prev_obs.process_user = sock.process_user or prev_obs.process_user
            prev_obs.parent_process = sock.parent_process or prev_obs.parent_process
            prev_obs.service_name = service.service_name
            prev_obs.service_confidence = service.confidence
            prev_obs.service_version = service.version or prev_obs.service_version
            prev_obs.exposure = exposure
            prev_obs.risk_level = risk.risk_level
            prev_obs.risk_score = risk.risk_score
            prev_obs.risk_reasons = risk.reasons
            prev_obs.baseline_status = baseline_status
            prev_obs.last_seen_at = datetime.now(UTC)

        # 3. Process Unchanged Sockets (update last_seen_at)
        for prev_obs, _, _, baseline_status in diff.unchanged_observations:
            prev_obs.last_seen_at = datetime.now(UTC)
            prev_obs.baseline_status = baseline_status

        # 4. Process Closed Sockets
        for closed_obs in diff.closed_observations:
            closed_obs.is_active = False
            closed_obs.state = PortState.closed

        # 5. Persist Generated Events
        event_orm_map = {}
        for evt in diff.generated_events:
            event_orm = PortEvent(
                host_id=host.id,
                event_type=evt.event_type,
                protocol=evt.protocol,
                port=evt.port,
                address=evt.address,
                process_name=evt.process_name,
                process_id=evt.process_id,
                service_name=evt.service_name,
                severity=evt.severity,
                risk_score=evt.risk_score,
                old_value=evt.old_value,
                new_value=evt.new_value,
                details=evt.details,
                event_time=evt.event_time,
            )
            self.db.add(event_orm)
            self.db.flush()
            event_orm_map[id(evt)] = event_orm

        # 6. Deduplicate & Persist Actionable Alerts
        generated_alerts = self.deduplicator.build_alerts_from_events(
            host_id=host.id,
            events=diff.generated_events,
        )
        alerts_count = 0
        for alert in generated_alerts:
            linked_event = event_orm_map.get(id(alert.event)) if alert.event else None
            alert_orm = PortAlert(
                host_id=host.id,
                event_id=linked_event.id if linked_event else None,
                alert_type=alert.alert_type,
                severity=alert.severity,
                title=alert.title,
                description=alert.description,
            )
            self.db.add(alert_orm)
            alerts_count += 1

        self.db.commit()

        # Bridge newly generated port alerts into live SecurityEvent pipeline (fault-isolated)
        if generated_alerts:
            try:
                from cyberhunter.domain.enums import DataEnvironment, TelemetrySource
                from cyberhunter.schemas.soc import LiveTelemetryEventItem
                from cyberhunter.services.security_event_service import SecurityEventService

                live_items = [
                    LiveTelemetryEventItem(
                        source_type=TelemetrySource.endpoint_telemetry,
                        detection_source="port-intelligence-engine",
                        environment=DataEnvironment.live,
                        dest_ip=a.event.address if a.event else None,
                        dest_port=a.event.port if a.event else None,
                        protocol=a.event.protocol.value if a.event else None,
                        hostname=host.hostname,
                        process_name=a.event.process_name if a.event else None,
                        summary=f"{a.title}: {a.description}"[:500],
                        event_type=a.alert_type.value,
                        raw={
                            "alert_type": a.alert_type.value,
                            "severity": a.severity.value,
                            "port": a.event.port if a.event else None,
                            "process": a.event.process_name if a.event else None,
                        },
                    )
                    for a in generated_alerts
                ]
                SecurityEventService(self.db).ingest_events(
                    live_items, environment=DataEnvironment.live, actor=actor
                )
                self.db.commit()
            except Exception:
                logger.exception("port_alert_security_event_bridge_failed")

        # Query all current active ports for return
        active_ports = list(
            self.db.scalars(
                select(PortObservation).where(
                    PortObservation.host_id == host.id,
                    PortObservation.is_active.is_(True),
                ).order_by(PortObservation.risk_score.desc(), PortObservation.port.asc())
            )
        )

        return PortScanResult(
            host_id=host.id,
            hostname=host.hostname,
            scanned_sockets_count=len(sockets),
            active_ports_count=len(active_ports),
            new_ports_detected=len(diff.new_sockets),
            closed_ports_detected=len(diff.closed_observations),
            alerts_generated=alerts_count,
            ports=active_ports,
        )

    # -----------------------------------------------------------------------
    # Baseline Management
    # -----------------------------------------------------------------------

    def list_baselines(self, host_id: UUID | None = None, role: str | None = None) -> list[PortBaseline]:
        stmt = select(PortBaseline)
        if host_id:
            stmt = stmt.where((PortBaseline.host_id == host_id) | (PortBaseline.host_id.is_(None)))
        if role:
            stmt = stmt.where((PortBaseline.role == role) | (PortBaseline.role.is_(None)))
        return list(self.db.scalars(stmt.order_by(PortBaseline.port.asc())))

    def create_baseline(self, payload: PortBaselineCreate, actor: User) -> PortBaseline:
        baseline = PortBaseline(
            host_id=payload.host_id,
            role=payload.role,
            protocol=payload.protocol,
            port=payload.port,
            address_pattern=payload.address_pattern,
            process_name_pattern=payload.process_name_pattern,
            service_name=payload.service_name,
            is_allowed=payload.is_allowed,
            description=payload.description,
            expires_at=payload.expires_at,
            created_by_id=actor.id,
        )
        self.db.add(baseline)
        self.db.commit()
        self.db.refresh(baseline)
        return baseline

    def delete_baseline(self, baseline_id: UUID) -> None:
        baseline = self.db.get(PortBaseline, baseline_id)
        if baseline is None:
            raise DomainError("Baseline not found", "The baseline rule does not exist.", 404)
        self.db.delete(baseline)
        self.db.commit()

    # -----------------------------------------------------------------------
    # Events & Alerts
    # -----------------------------------------------------------------------

    def list_events(self, host_id: UUID | None = None, limit: int = 50, offset: int = 0) -> list[PortEvent]:
        stmt = select(PortEvent)
        if host_id:
            stmt = stmt.where(PortEvent.host_id == host_id)
        return list(self.db.scalars(stmt.order_by(PortEvent.event_time.desc()).limit(limit).offset(offset)))

    def list_alerts(
        self,
        host_id: UUID | None = None,
        unacknowledged_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PortAlert]:
        stmt = select(PortAlert)
        if host_id:
            stmt = stmt.where(PortAlert.host_id == host_id)
        if unacknowledged_only:
            stmt = stmt.where(PortAlert.is_acknowledged.is_(False))
        return list(self.db.scalars(stmt.order_by(PortAlert.created_at.desc()).limit(limit).offset(offset)))

    def acknowledge_alert(self, alert_id: UUID, actor: User) -> PortAlert:
        alert = self.db.get(PortAlert, alert_id)
        if alert is None:
            raise DomainError("Alert not found", "The port alert does not exist.", 404)
        alert.is_acknowledged = True
        alert.acknowledged_by_id = actor.id
        alert.acknowledged_at = datetime.now(UTC)
        self.db.commit()
        self.db.refresh(alert)
        return alert

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    def _load_baseline_rules(self, host: Host) -> list[BaselineRule]:
        baselines = list(
            self.db.scalars(
                select(PortBaseline).where(
                    (PortBaseline.host_id == host.id)
                    | (PortBaseline.host_id.is_(None))
                    | (PortBaseline.role == host.role)
                )
            )
        )
        return [
            BaselineRule(
                protocol=b.protocol,
                port=b.port,
                address_pattern=b.address_pattern,
                process_name_pattern=b.process_name_pattern,
                service_name=b.service_name,
                is_allowed=b.is_allowed,
                description=b.description,
            )
            for b in baselines
        ]
