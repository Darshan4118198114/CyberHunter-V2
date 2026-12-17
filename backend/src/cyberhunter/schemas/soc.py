"""Pydantic schemas for CyberHunter SOC operations, live monitoring, incidents, and response."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from cyberhunter.domain.enums import (
    AttackCategory,
    DataEnvironment,
    EventClassification,
    IncidentStatus,
    IOCType,
    ResponseActionStatus,
    ResponseActionType,
    RiskLevel,
    Severity,
    TelemetrySource,
    ThreatIntelVerdict,
)


class RiskFactorBreakdown(BaseModel):
    factor: str
    weight: int
    detail: str
    reliability: int = 80


class SecurityEventRead(BaseModel):
    id: UUID
    event_fingerprint: str
    case_id: UUID | None
    incident_id: UUID | None
    evidence_id: UUID | None
    environment: DataEnvironment
    classification: EventClassification
    attack_category: AttackCategory
    source_type: TelemetrySource
    detection_source: str
    timestamp: datetime
    src_ip: str | None
    dest_ip: str | None
    src_port: int | None
    dest_port: int | None
    protocol: str | None
    hostname: str | None
    username: str | None
    process_name: str | None
    domain: str | None
    file_hash: str | None
    mitre_technique_id: str | None
    mitre_tactic: str | None
    severity: Severity
    confidence: int
    risk_score: int
    risk_explanation: list[dict[str, Any]]
    evidence_summary: str
    raw_payload: dict[str, Any]
    normalized_observables: dict[str, Any]
    response_status: str
    rule_id: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class LiveTelemetryEventItem(BaseModel):
    source_type: TelemetrySource = TelemetrySource.generic_json
    detection_source: str | None = Field(default=None, max_length=160)
    environment: DataEnvironment = DataEnvironment.live
    timestamp: datetime | None = None
    src_ip: str | None = Field(default=None, max_length=128)
    dest_ip: str | None = Field(default=None, max_length=128)
    src_port: int | None = Field(default=None, ge=1, le=65535)
    dest_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=32)
    hostname: str | None = Field(default=None, max_length=255)
    username: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)
    command_line: str | None = Field(default=None, max_length=4000)
    domain: str | None = Field(default=None, max_length=255)
    file_hash: str | None = Field(default=None, max_length=128)
    bytes_out: int | None = Field(default=None, ge=0)
    summary: str = Field(min_length=3, max_length=500)
    event_type: str = Field(default="telemetry_event", max_length=120)
    raw: dict[str, Any] = Field(default_factory=dict)


class SecurityEventIngestRequest(BaseModel):
    case_id: UUID | None = None
    environment: DataEnvironment = DataEnvironment.live
    events: list[LiveTelemetryEventItem] = Field(min_length=1, max_length=200)


class SecurityEventIngestResponse(BaseModel):
    ingested_count: int
    deduplicated_count: int
    incidents_created_or_updated: list[UUID]
    events: list[SecurityEventRead]
    latency_ms: float


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    description: str = Field(min_length=5, max_length=8000)
    severity: Severity = Severity.medium
    environment: DataEnvironment = DataEnvironment.live
    case_id: UUID | None = None
    affected_assets: list[dict[str, Any]] = Field(default_factory=list)
    related_alert_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    assigned_to_id: UUID | None = None


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=240)
    description: str | None = Field(default=None, min_length=5, max_length=8000)
    severity: Severity | None = None
    status: IncidentStatus | None = None
    assigned_to_id: UUID | None = None
    resolution_details: str | None = Field(default=None, max_length=8000)


class IncidentNoteCreate(BaseModel):
    note: str = Field(min_length=2, max_length=4000)


class IncidentRead(BaseModel):
    id: UUID
    incident_key: str
    title: str
    description: str
    severity: Severity
    status: IncidentStatus
    environment: DataEnvironment
    case_id: UUID | None
    first_observed_at: datetime
    last_observed_at: datetime
    affected_assets: list[dict[str, Any]]
    related_alert_ids: list[str]
    evidence_ids: list[str]
    mitre_techniques: list[str]
    risk_score: int
    confidence: int
    assigned_to_id: UUID | None
    investigation_notes: list[dict[str, Any]]
    response_actions_summary: list[dict[str, Any]]
    resolution_details: str | None
    resolved_at: datetime | None
    created_by_id: UUID | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class IncidentDetail(IncidentRead):
    security_events: list[SecurityEventRead] = Field(default_factory=list)
    response_actions: list[ResponseActionRead] = Field(default_factory=list)


class ResponseActionRequest(BaseModel):
    incident_id: UUID | None = None
    case_id: UUID | None = None
    security_event_id: UUID | None = None
    action_type: ResponseActionType
    target: str = Field(min_length=1, max_length=320)
    parameters: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=5, max_length=4000)
    execute_immediately: bool = False


class ResponseActionDecision(BaseModel):
    approve: bool
    note: str | None = Field(default=None, max_length=1000)
    execute_now: bool = False


class ResponseActionRollback(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


class ResponseActionRead(BaseModel):
    id: UUID
    incident_id: UUID | None
    case_id: UUID | None
    security_event_id: UUID | None
    action_type: ResponseActionType
    target: str
    parameters: dict[str, Any]
    rationale: str
    status: ResponseActionStatus
    requires_approval: bool
    integration_adapter: str
    execution_mode: str
    execution_result: dict[str, Any]
    rollback_payload: dict[str, Any]
    requested_by_id: UUID
    approved_by_id: UUID | None
    executed_by_id: UUID | None
    requested_at: datetime
    approved_at: datetime | None
    executed_at: datetime | None
    rolled_back_at: datetime | None
    error_message: str | None

    model_config = {"from_attributes": True}


class EmergencyStopRequest(BaseModel):
    active: bool
    reason: str = Field(min_length=3, max_length=1000)


class ResponseControlRead(BaseModel):
    emergency_stop_active: bool
    reason: str | None
    updated_at: datetime
    integrations_configured: dict[str, bool]


class ThreatIntelLookupRequest(BaseModel):
    ioc_type: IOCType
    value: str = Field(min_length=1, max_length=600)
    force_refresh: bool = False


class ThreatIntelProviderResult(BaseModel):
    provider: str
    provider_type: str
    verdict: ThreatIntelVerdict
    confidence: int
    source_reliability: int
    status: str
    attributes: dict[str, Any]
    fetched_at: datetime
    expires_at: datetime
    is_fresh: bool


class ThreatIntelEnrichmentResult(BaseModel):
    ioc_type: IOCType
    normalized_value: str
    aggregated_verdict: ThreatIntelVerdict
    aggregated_confidence: int
    source_reliability: int
    provider_results: list[ThreatIntelProviderResult]


class ThreatIntelPluginStatus(BaseModel):
    name: str
    provider_type: str
    description: str
    configured: bool
    source_reliability: int


class MitreCoverageItem(BaseModel):
    technique_id: str
    name: str
    tactic: str
    description: str
    detection_rules: list[str]
    event_hits: int
    observation_hits: int
    covered: bool


class MitreCoverageReport(BaseModel):
    total_techniques: int
    covered_techniques: int
    coverage_percentage: int
    detection_gaps: list[str]
    items: list[MitreCoverageItem]


class HuntQueryRequest(BaseModel):
    query: str | None = Field(default=None, max_length=300)
    ip: str | None = Field(default=None, max_length=128)
    domain: str | None = Field(default=None, max_length=255)
    file_hash: str | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)
    event_id: UUID | None = None
    severity: Severity | None = None
    environment: DataEnvironment | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None
    limit: int = Field(default=100, ge=1, le=500)


class SavedHuntQueryCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = Field(default="", max_length=1000)
    query_params: dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = True


class SavedHuntQueryRead(BaseModel):
    id: UUID
    name: str
    description: str
    query_params: dict[str, Any]
    is_shared: bool
    created_by_id: UUID
    created_at: datetime

    model_config = {"from_attributes": True}


class HuntResult(BaseModel):
    total_matches: int
    security_events: list[SecurityEventRead]
    related_iocs: list[dict[str, Any]]
    related_incidents: list[dict[str, Any]]
    correlated_entities: list[dict[str, Any]]


class ThreatClusterCandidate(BaseModel):
    cluster_id: str
    cluster_name: str
    probability: float = Field(ge=0.0, le=1.0)
    confidence_level: str
    supporting_evidence: list[str]
    contradictory_evidence: list[str]
    ttp_overlaps: list[str]
    ioc_overlaps: list[str]
    temporal_alignment: str
    source_reliability: int


class ProbabilisticAttributionRead(BaseModel):
    scope_type: str
    scope_id: UUID
    methodology: str
    uncertainty_notice: str
    candidates: list[ThreatClusterCandidate]
    alternative_explanations: list[str]
    generated_at: datetime


class DevelopingThreatChain(BaseModel):
    chain_id: str
    target_entity: str
    stages_observed: list[str]
    mitre_techniques: list[str]
    cumulative_risk_score: int
    risk_level: RiskLevel
    confidence: int
    explanation: str
    supporting_event_ids: list[UUID]
    recommended_actions: list[dict[str, Any]]


class ProactiveThreatAssessmentRead(BaseModel):
    generated_at: datetime
    overall_posture: str
    active_chains: list[DevelopingThreatChain]
    anomalies: list[dict[str, Any]]
    preventive_recommendations: list[dict[str, Any]]


class TelemetrySourceHealthRead(BaseModel):
    source_name: str
    status: str
    last_ingestion_at: datetime | None
    last_latency_ms: int | None
    events_ingested: int
    error_count: int
    last_error: str | None


class CommandCentrePostureRead(BaseModel):
    generated_at: datetime
    security_posture: str
    posture_score: int
    active_incidents: int
    critical_alerts: int
    high_alerts: int
    monitored_endpoints: int
    total_security_events: int
    blocked_connections: int
    unresolved_investigations: int
    pending_response_approvals: int
    emergency_stop_active: bool
    environment_breakdown: dict[str, int]
    classification_breakdown: dict[str, int]
    attack_category_breakdown: dict[str, int]
    severity_breakdown: dict[str, int]
    detection_engine_health: str
    source_health: list[TelemetrySourceHealthRead]
    recent_incidents: list[IncidentRead]
    recent_threat_intel_updates: list[dict[str, Any]]


class ForensicIntegrityRead(BaseModel):
    evidence_id: UUID
    case_id: UUID
    summary: str
    source: str
    stored_sha256: str | None
    computed_sha256: str
    integrity_status: str
    observed_at: datetime | None
    created_at: datetime
    producer_agent: str | None
    access_audit_count: int
