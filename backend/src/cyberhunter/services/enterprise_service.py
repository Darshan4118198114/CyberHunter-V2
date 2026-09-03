from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cyberhunter.core.config import Settings, get_settings
from cyberhunter.domain.enums import CaseStatus, UserRole
from cyberhunter.infrastructure.models import (
    IOC,
    AuditEvent,
    Case,
    Evidence,
    Observation,
    TelemetryIngestion,
    User,
)
from cyberhunter.ingestion.registry import parser_registry
from cyberhunter.intelligence.plugins import threat_intel_registry
from cyberhunter.schemas.enterprise import DashboardMetric, PluginRecord, RoleDashboard


class EnterpriseService:
    def __init__(self, db: Session):
        self.db = db

    def plugins(self) -> list[PluginRecord]:
        settings = get_settings()
        records: list[PluginRecord] = []

        for parser in parser_registry.list():
            records.append(
                PluginRecord(
                    name=parser.name,
                    category="ingestion",
                    description=parser.description,
                    status="enabled",
                    capabilities=[
                        parser.source_type.value,
                        *[item.value for item in parser.supported_formats],
                    ],
                )
            )
        for plugin in threat_intel_registry.list():
            records.append(
                PluginRecord(
                    name=plugin.name,
                    category="threat_intelligence",
                    description=plugin.description,
                    status="enabled",
                    capabilities=[plugin.provider_type.value],
                )
            )
        records.extend(
            [
                PluginRecord(
                    name="attack-dna",
                    category="assistant",
                    description="Compares current cases with historical evidence patterns.",
                    status="enabled",
                    capabilities=["similarity", "campaign_comparison", "evidence_citations"],
                ),
                PluginRecord(
                    name="elasticsearch-advanced-search",
                    category="search",
                    description="Indexes and searches cases, evidence, observations, and IOCs.",
                    status="enabled",
                    capabilities=["full_text", "case_filter", "database_fallback"],
                ),
                PluginRecord(
                    name="port-intelligence-engine",
                    category="sensor",
                    description="Continuous host attack surface monitoring, process mapping, reachability, and risk scoring.",
                    status="enabled" if settings.port_monitor_enabled else "disabled",
                    capabilities=["tcp", "udp", "ipv4", "ipv6", "process_mapping", "baseline_detection", "risk_scoring", "alert_deduplication"],
                ),
            ]
        )
        return records

    def runtime_configuration(self, settings: Settings) -> dict:
        embedded = settings.embedded_mode
        return {
            "app_name": settings.app_name,
            "environment": settings.environment,
            "rate_limit_requests": settings.rate_limit_requests,
            "rate_limit_window_seconds": settings.rate_limit_window_seconds,
            "global_rate_limit_requests": settings.global_rate_limit_requests,
            "global_rate_limit_window_seconds": settings.global_rate_limit_window_seconds,
            "cache_ttl_seconds": settings.cache_ttl_seconds,
            "max_upload_bytes": settings.max_upload_bytes,
            "port_monitoring": {
                "enabled": settings.port_monitor_enabled,
                "interval_seconds": settings.port_monitor_interval_seconds,
                "tcp": settings.port_monitor_tcp,
                "udp": settings.port_monitor_udp,
                "ipv4": settings.port_monitor_ipv4,
                "ipv6": settings.port_monitor_ipv6,
                "process_mapping": settings.port_monitor_process_mapping,
                "service_identification": settings.port_monitor_service_identification,
                "baseline_detection": settings.port_monitor_baseline_detection,
                "risk_scoring": settings.port_monitor_risk_scoring,
                "alerting": settings.port_monitor_alerting,
                "cooldown_seconds": settings.port_monitor_alert_cooldown_seconds,
            },
            "integrations": {

                "database": "embedded_sqlite" if embedded else "postgres_configured",
                "cache": "embedded_memory" if embedded else "redis_configured",
                "graph": "database_fallback" if embedded else "neo4j_configured",
                "search": "database_fallback" if embedded else "elasticsearch_configured",
                "postgres": "embedded_sqlite" if embedded else "configured",
                "redis": "embedded_memory" if embedded else "configured",
                "neo4j": "database_fallback" if embedded else "configured",
                "elasticsearch": "database_fallback" if embedded else "configured",
            },
            "security": {
                "jwt_issuer": settings.jwt_issuer,
                "access_token_minutes": settings.access_token_expire_minutes,
                "refresh_token_days": settings.refresh_token_expire_days,
                "security_headers": True,
                "audit_trails": True,
            },
        }

    def dashboard(self, actor: User) -> RoleDashboard:
        open_cases = self._count(select(func.count()).select_from(Case))
        active_cases = self._count(
            select(func.count()).select_from(Case).where(Case.status != CaseStatus.closed)
        )
        evidence_count = self._count(select(func.count()).select_from(Evidence))
        observation_count = self._count(select(func.count()).select_from(Observation))
        ioc_count = self._count(select(func.count()).select_from(IOC))
        ingestion_count = self._count(select(func.count()).select_from(TelemetryIngestion))
        metrics = [
            DashboardMetric(label="Total cases", value=open_cases, detail="All retained cases"),
            DashboardMetric(label="Active cases", value=active_cases, detail="Open work queue"),
            DashboardMetric(label="Evidence", value=evidence_count, detail="Immutable objects"),
            DashboardMetric(
                label="Observations",
                value=observation_count,
                detail="Derived findings",
            ),
        ]
        if actor.role in (UserRole.admin, UserRole.threat_hunter):
            metrics.append(DashboardMetric(label="IOCs", value=ioc_count, detail="Extracted IOCs"))
        if actor.role == UserRole.admin:
            metrics.append(
                DashboardMetric(label="Ingestions", value=ingestion_count, detail="Upload jobs")
            )
        work_queue = self._work_queue(actor)
        return RoleDashboard(
            role=actor.role.value,
            generated_at=datetime.now(UTC),
            metrics=metrics,
            work_queue=work_queue,
        )

    def audit_events(self, limit: int) -> list[AuditEvent]:
        return list(
            self.db.scalars(
                select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(limit)
            )
        )

    def _work_queue(self, actor: User) -> list[dict]:
        stmt = select(Case).where(Case.status != CaseStatus.closed)
        if actor.role == UserRole.viewer:
            stmt = stmt.limit(10)
        elif actor.role != UserRole.admin:
            stmt = stmt.where((Case.assigned_to_id == actor.id) | (Case.assigned_to_id.is_(None)))
        cases = self.db.scalars(stmt.order_by(Case.updated_at.desc()).limit(10)).all()
        return [
            {
                "case_id": str(item.id),
                "title": item.title,
                "severity": item.severity.value,
                "status": item.status.value,
                "updated_at": item.updated_at.isoformat(),
            }
            for item in cases
        ]

    def _count(self, stmt) -> int:
        return int(self.db.execute(stmt).scalar_one())
