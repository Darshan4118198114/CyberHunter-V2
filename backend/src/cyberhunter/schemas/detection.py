from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from cyberhunter.domain.enums import DetectionType, RiskLevel
from cyberhunter.schemas.cases import InvestigationRead, ObservationRead


class DetectionRunRequest(BaseModel):
    case_id: UUID | None = None
    evidence_ids: list[UUID] | None = Field(default=None, max_length=500)


class DetectionRunRead(BaseModel):
    id: UUID
    case_id: UUID
    detection_type: DetectionType
    risk_level: RiskLevel
    risk_score: int
    summary: str
    supporting_evidence_ids: list[str]
    generated_observation_ids: list[str]
    generated_investigation_id: UUID | None
    created_by_id: UUID
    created_at: datetime

    model_config = {"from_attributes": True}


class DetectionResult(BaseModel):
    detection_run: DetectionRunRead
    observations: list[ObservationRead]
    investigation: InvestigationRead | None
    supporting_evidence_ids: list[UUID]
    explanation: str


class TimelineEvent(BaseModel):
    event_type: str
    occurred_at: datetime
    title: str
    detail: str
    evidence_ids: list[UUID] = []
    metadata: dict[str, Any] = {}


class RiskScoreRead(BaseModel):
    case_id: UUID
    risk_score: int
    risk_level: RiskLevel
    factors: list[str]
    supporting_evidence_ids: list[UUID]


class EvidenceCorrelationRead(BaseModel):
    observable: str
    value: str
    evidence_ids: list[UUID]
    explanation: str


class CaseLinkRead(BaseModel):
    case_id: UUID
    linked_case_id: UUID
    shared_observables: dict[str, str]
    supporting_evidence_ids: list[UUID]
    explanation: str
