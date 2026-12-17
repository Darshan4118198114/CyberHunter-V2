import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from cyberhunter.domain.enums import (
    AttackCategory,
    BaselineStatus,
    CaseStatus,
    DataEnvironment,
    DetectionType,
    EventClassification,
    EvidenceKind,
    EvidenceRelationshipType,
    EvidenceStatus,
    ExposureLevel,
    IncidentStatus,
    IngestionStatus,
    InvestigationStatus,
    IOCType,
    ObservationType,
    PortAlertType,
    PortEventType,
    PortProtocol,
    PortState,
    ResponseActionStatus,
    ResponseActionType,
    RiskLevel,
    ServiceConfidence,
    Severity,
    TelemetryFormat,
    TelemetrySource,
    ThreatIntelVerdict,
    UserRole,
)


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(Enum(UserRole), nullable=False, default=UserRole.analyst)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    cases: Mapped[list["Case"]] = relationship(
        back_populates="created_by", foreign_keys="Case.created_by_id"
    )
    assigned_cases: Mapped[list["Case"]] = relationship(
        back_populates="assigned_to", foreign_keys="Case.assigned_to_id"
    )


class Case(Base, TimestampMixin):
    __tablename__ = "cases"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    status: Mapped[CaseStatus] = mapped_column(
        Enum(CaseStatus), nullable=False, default=CaseStatus.open
    )
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    assigned_to_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    created_by: Mapped[User] = relationship(back_populates="cases", foreign_keys=[created_by_id])
    assigned_to: Mapped[User | None] = relationship(
        back_populates="assigned_cases", foreign_keys=[assigned_to_id]
    )
    closed_by: Mapped[User | None] = relationship(foreign_keys=[closed_by_id])
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    investigations: Mapped[list["Investigation"]] = relationship(back_populates="case")


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    kind: Mapped[EvidenceKind] = mapped_column(Enum(EvidenceKind), nullable=False)
    status: Mapped[EvidenceStatus] = mapped_column(
        Enum(EvidenceStatus), nullable=False, default=EvidenceStatus.active
    )
    source: Mapped[str] = mapped_column(String(240), nullable=False)
    summary: Mapped[str] = mapped_column(String(300), nullable=False)
    content: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    version_group_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), index=True, nullable=False, default=uuid.uuid4
    )
    previous_version_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    case: Mapped[Case] = relationship(back_populates="evidence")
    created_by: Mapped[User] = relationship()
    previous_version: Mapped["Evidence | None"] = relationship(remote_side=[id])
    observations: Mapped[list["Observation"]] = relationship(back_populates="evidence")
    outgoing_relationships: Mapped[list["EvidenceRelationship"]] = relationship(
        back_populates="source_evidence",
        foreign_keys="EvidenceRelationship.source_evidence_id",
        cascade="all, delete-orphan",
    )
    incoming_relationships: Mapped[list["EvidenceRelationship"]] = relationship(
        back_populates="target_evidence",
        foreign_keys="EvidenceRelationship.target_evidence_id",
    )

    @property
    def producer_agent(self) -> str | None:
        """Return a persisted producer name or a clearly source-inferred collector."""
        return self._producer_attribution()[0]

    @property
    def producer_attribution(self) -> str:
        """Describe whether producer identity is persisted, inferred, or unknown."""
        return self._producer_attribution()[1]

    def _producer_attribution(self) -> tuple[str | None, str]:
        for key in ("producer_agent", "collector_agent", "agent"):
            explicit = self.evidence_metadata.get(key)
            if explicit:
                return str(explicit), "persisted"

        source = self.source.strip()
        lowered = source.lower()
        source_agents = (
            ("sysmon", "Sysmon Telemetry Agent"),
            ("suricata", "Suricata Network Agent"),
            ("zeek", "Zeek Network Agent"),
            ("windows", "Windows Event Agent"),
            ("osquery", "Endpoint Query Agent"),
            ("endpoint", "Endpoint Detection Agent"),
            ("edr", "Endpoint Detection Agent"),
            ("email", "Email Security Agent"),
            ("threat", "Threat Intelligence Agent"),
            ("ioc", "Threat Intelligence Agent"),
            ("analyst", "Analyst Evidence Agent"),
            ("manual", "Analyst Evidence Agent"),
            ("generic", "Generic Ingestion Agent"),
        )
        for token, agent_name in source_agents:
            if token in lowered:
                return agent_name, "inferred_from_source"
        return None, "unknown"


class Observation(Base):
    __tablename__ = "observations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True
    )
    observation_type: Mapped[ObservationType] = mapped_column(Enum(ObservationType), nullable=False)
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    source: Mapped[str] = mapped_column(String(240), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    observation_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    case: Mapped[Case] = relationship()
    evidence: Mapped[Evidence | None] = relationship(back_populates="observations")
    created_by: Mapped[User] = relationship()


class Investigation(Base, TimestampMixin):
    __tablename__ = "investigations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    hypothesis: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[InvestigationStatus] = mapped_column(
        Enum(InvestigationStatus), nullable=False, default=InvestigationStatus.active
    )
    lead_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    findings: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)

    case: Mapped[Case] = relationship(back_populates="investigations")
    lead: Mapped[User | None] = relationship()


class EvidenceRelationship(Base):
    __tablename__ = "evidence_relationships"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False
    )
    target_evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False
    )
    relationship_type: Mapped[EvidenceRelationshipType] = mapped_column(
        Enum(EvidenceRelationshipType), nullable=False
    )
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    source_evidence: Mapped[Evidence] = relationship(
        back_populates="outgoing_relationships", foreign_keys=[source_evidence_id]
    )
    target_evidence: Mapped[Evidence] = relationship(
        back_populates="incoming_relationships", foreign_keys=[target_evidence_id]
    )
    created_by: Mapped[User] = relationship()


class TelemetryIngestion(Base):
    __tablename__ = "telemetry_ingestions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    source_type: Mapped[TelemetrySource] = mapped_column(Enum(TelemetrySource), nullable=False)
    file_format: Mapped[TelemetryFormat] = mapped_column(Enum(TelemetryFormat), nullable=False)
    filename: Mapped[str] = mapped_column(String(260), nullable=False)
    payload: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[IngestionStatus] = mapped_column(
        Enum(IngestionStatus), nullable=False, default=IngestionStatus.queued
    )
    total_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    accepted_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    errors: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    case: Mapped[Case | None] = relationship()
    created_by: Mapped[User] = relationship()


class DetectionRun(Base):
    __tablename__ = "detection_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    detection_type: Mapped[DetectionType] = mapped_column(Enum(DetectionType), nullable=False)
    risk_level: Mapped[RiskLevel] = mapped_column(Enum(RiskLevel), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    generated_observation_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    generated_investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True
    )
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    case: Mapped[Case] = relationship()
    generated_investigation: Mapped[Investigation | None] = relationship()
    created_by: Mapped[User] = relationship()


class IOC(Base, TimestampMixin):
    __tablename__ = "iocs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ioc_type: Mapped[IOCType] = mapped_column(Enum(IOCType), nullable=False)
    value: Mapped[str] = mapped_column(String(600), nullable=False, index=True)
    normalized_value: Mapped[str] = mapped_column(String(600), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(160), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    context: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )

    evidence: Mapped[Evidence | None] = relationship()
    case: Mapped[Case | None] = relationship()


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    technique_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    tactic: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    detection_pattern: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)


class ObservationMitreMapping(Base):
    __tablename__ = "observation_mitre_mappings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    observation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("observations.id", ondelete="CASCADE"), nullable=False
    )
    technique_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("mitre_techniques.id", ondelete="CASCADE"), nullable=False
    )
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    observation: Mapped[Observation] = relationship()
    technique: Mapped[MitreTechnique] = relationship()


class RefreshSession(Base):
    __tablename__ = "refresh_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    refresh_token_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    user_agent: Mapped[str | None] = mapped_column(String(300), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user: Mapped[User] = relationship()


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user: Mapped[User] = relationship()


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    event_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True, nullable=False
    )

    actor: Mapped[User | None] = relationship()


class Host(Base, TimestampMixin):
    __tablename__ = "hosts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    os_type: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    os_release: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    ip_addresses: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    agent_version: Mapped[str] = mapped_column(String(64), nullable=False, default="1.0.0")
    role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    ports: Mapped[list["PortObservation"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    port_events: Mapped[list["PortEvent"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    baselines: Mapped[list["PortBaseline"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["PortAlert"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class PortObservation(Base, TimestampMixin):
    __tablename__ = "port_observations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    protocol: Mapped[PortProtocol] = mapped_column(Enum(PortProtocol), nullable=False)
    address: Mapped[str] = mapped_column(String(128), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    ip_version: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    state: Mapped[PortState] = mapped_column(
        Enum(PortState), nullable=False, default=PortState.listening
    )
    process_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    process_name: Mapped[str] = mapped_column(String(255), nullable=False, default="UNKNOWN")
    executable_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    process_user: Mapped[str | None] = mapped_column(String(255), nullable=True)
    parent_process: Mapped[str | None] = mapped_column(String(255), nullable=True)
    service_name: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN")
    service_confidence: Mapped[ServiceConfidence] = mapped_column(
        Enum(ServiceConfidence), nullable=False, default=ServiceConfidence.unknown
    )
    service_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    exposure: Mapped[ExposureLevel] = mapped_column(
        Enum(ExposureLevel), nullable=False, default=ExposureLevel.unknown
    )
    risk_level: Mapped[RiskLevel] = mapped_column(
        Enum(RiskLevel), nullable=False, default=RiskLevel.low
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_reasons: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    baseline_status: Mapped[BaselineStatus] = mapped_column(
        Enum(BaselineStatus), nullable=False, default=BaselineStatus.unclassified
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    host: Mapped[Host] = relationship(back_populates="ports")


class PortBaseline(Base):
    __tablename__ = "port_baselines"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=True
    )
    role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    protocol: Mapped[PortProtocol] = mapped_column(Enum(PortProtocol), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    address_pattern: Mapped[str | None] = mapped_column(String(128), nullable=True)
    process_name_pattern: Mapped[str | None] = mapped_column(String(255), nullable=True)
    service_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_allowed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    host: Mapped[Host | None] = relationship(back_populates="baselines")
    created_by: Mapped[User | None] = relationship()


class PortEvent(Base):
    __tablename__ = "port_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    event_type: Mapped[PortEventType] = mapped_column(Enum(PortEventType), nullable=False)
    protocol: Mapped[PortProtocol] = mapped_column(Enum(PortProtocol), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    address: Mapped[str] = mapped_column(String(128), nullable=False)
    process_name: Mapped[str] = mapped_column(String(255), nullable=False, default="UNKNOWN")
    process_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    service_name: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN")
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity), nullable=False, default=Severity.low
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    old_value: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    new_value: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    host: Mapped[Host] = relationship(back_populates="port_events")


class PortAlert(Base):
    __tablename__ = "port_alerts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    event_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("port_events.id", ondelete="SET NULL"), nullable=True
    )
    alert_type: Mapped[PortAlertType] = mapped_column(Enum(PortAlertType), nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    is_acknowledged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    acknowledged_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    host: Mapped[Host] = relationship(back_populates="alerts")
    event: Mapped[PortEvent | None] = relationship()
    acknowledged_by: Mapped[User | None] = relationship()


class Incident(Base, TimestampMixin):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_key: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), index=True, nullable=False)
    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus), index=True, nullable=False, default=IncidentStatus.new
    )
    environment: Mapped[DataEnvironment] = mapped_column(
        Enum(DataEnvironment), index=True, nullable=False, default=DataEnvironment.live
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="SET NULL"), index=True, nullable=True
    )
    first_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    affected_assets: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    related_alert_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    assigned_to_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    investigation_notes: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    response_actions_summary: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    resolution_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    case: Mapped[Case | None] = relationship()
    assigned_to: Mapped[User | None] = relationship(foreign_keys=[assigned_to_id])
    created_by: Mapped[User | None] = relationship(foreign_keys=[created_by_id])


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_fingerprint: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="SET NULL"), index=True, nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), index=True, nullable=True
    )
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence.id", ondelete="SET NULL"), index=True, nullable=True
    )
    environment: Mapped[DataEnvironment] = mapped_column(
        Enum(DataEnvironment), index=True, nullable=False, default=DataEnvironment.live
    )
    classification: Mapped[EventClassification] = mapped_column(
        Enum(EventClassification),
        index=True,
        nullable=False,
        default=EventClassification.observed_event,
    )
    attack_category: Mapped[AttackCategory] = mapped_column(
        Enum(AttackCategory), index=True, nullable=False, default=AttackCategory.other
    )
    source_type: Mapped[TelemetrySource] = mapped_column(
        Enum(TelemetrySource), index=True, nullable=False, default=TelemetrySource.generic_json
    )
    detection_source: Mapped[str] = mapped_column(String(160), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, server_default=func.now(), nullable=False
    )
    src_ip: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    dest_ip: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dest_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    username: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    file_hash: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    mitre_technique_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(120), nullable=True)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), index=True, nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_explanation: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    evidence_summary: Mapped[str] = mapped_column(Text, nullable=False)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    normalized_observables: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    response_status: Mapped[str] = mapped_column(String(48), nullable=False, default="unreviewed")
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    case: Mapped[Case | None] = relationship()
    incident: Mapped[Incident | None] = relationship()
    evidence: Mapped[Evidence | None] = relationship()


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), index=True, nullable=True
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cases.id", ondelete="SET NULL"), index=True, nullable=True
    )
    security_event_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_events.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    action_type: Mapped[ResponseActionType] = mapped_column(
        Enum(ResponseActionType), index=True, nullable=False
    )
    target: Mapped[str] = mapped_column(String(320), nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[ResponseActionStatus] = mapped_column(
        Enum(ResponseActionStatus),
        index=True,
        nullable=False,
        default=ResponseActionStatus.pending_approval,
    )
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    integration_adapter: Mapped[str] = mapped_column(String(120), nullable=False, default="local-policy")
    execution_mode: Mapped[str] = mapped_column(String(64), nullable=False, default="pending")
    execution_result: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    rollback_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    requested_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    executed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    incident: Mapped[Incident | None] = relationship()
    case: Mapped[Case | None] = relationship()
    security_event: Mapped[SecurityEvent | None] = relationship()
    requested_by: Mapped[User] = relationship(foreign_keys=[requested_by_id])
    approved_by: Mapped[User | None] = relationship(foreign_keys=[approved_by_id])
    executed_by: Mapped[User | None] = relationship(foreign_keys=[executed_by_id])


class ResponseControlState(Base):
    __tablename__ = "response_control_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    emergency_stop_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class SavedHuntQuery(Base, TimestampMixin):
    __tablename__ = "saved_hunt_queries"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    query_params: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    is_shared: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )

    created_by: Mapped[User] = relationship()


class ThreatIntelRecord(Base):
    __tablename__ = "threat_intel_records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ioc_type: Mapped[IOCType] = mapped_column(Enum(IOCType), index=True, nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(600), index=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    verdict: Mapped[ThreatIntelVerdict] = mapped_column(
        Enum(ThreatIntelVerdict), nullable=False, default=ThreatIntelVerdict.unknown
    )
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_reliability: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    raw_response: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class TelemetrySourceHealth(Base):
    __tablename__ = "telemetry_source_health"

    source_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="healthy")
    last_ingestion_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    events_ingested: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

