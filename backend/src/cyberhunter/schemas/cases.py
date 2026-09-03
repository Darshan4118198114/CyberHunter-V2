from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from cyberhunter.domain.enums import (
    CaseStatus,
    EvidenceKind,
    EvidenceRelationshipType,
    EvidenceStatus,
    InvestigationStatus,
    ObservationType,
    Severity,
)


class CaseCreate(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    description: str = Field(min_length=10, max_length=8000)
    severity: Severity = Severity.medium


class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=180)
    description: str | None = Field(default=None, min_length=10, max_length=8000)
    severity: Severity | None = None
    status: CaseStatus | None = None


class CaseAssign(BaseModel):
    assigned_to_id: UUID


class CaseClose(BaseModel):
    summary: str = Field(min_length=10, max_length=4000)


class EvidenceCreate(BaseModel):
    kind: EvidenceKind
    source: str = Field(min_length=2, max_length=240)
    summary: str = Field(min_length=3, max_length=300)
    content: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=30)
    confidence: int = Field(ge=0, le=100)
    observed_at: datetime | None = None


class EvidenceVersionCreate(EvidenceCreate):
    change_summary: str = Field(min_length=5, max_length=500)


class EvidenceRelationshipCreate(BaseModel):
    target_evidence_id: UUID
    relationship_type: EvidenceRelationshipType
    rationale: str = Field(min_length=5, max_length=2000)


class ObservationCreate(BaseModel):
    evidence_id: UUID | None = None
    observation_type: ObservationType
    value: str = Field(min_length=2, max_length=500)
    source: str = Field(min_length=2, max_length=240)
    observed_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    hypothesis: str = Field(min_length=10, max_length=8000)
    lead_id: UUID | None = None
    findings: dict[str, Any] = Field(default_factory=dict)


class InvestigationUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=180)
    hypothesis: str | None = Field(default=None, min_length=10, max_length=8000)
    status: InvestigationStatus | None = None
    lead_id: UUID | None = None
    findings: dict[str, Any] | None = None


class EvidenceRelationshipRead(BaseModel):
    id: UUID
    source_evidence_id: UUID
    target_evidence_id: UUID
    relationship_type: EvidenceRelationshipType
    rationale: str
    created_by_id: UUID
    created_at: datetime

    model_config = {"from_attributes": True}


class ObservationRead(BaseModel):
    id: UUID
    case_id: UUID
    evidence_id: UUID | None
    observation_type: ObservationType
    value: str
    source: str
    observed_at: datetime
    observation_metadata: dict[str, Any] = Field(serialization_alias="metadata")
    created_by_id: UUID
    created_at: datetime

    model_config = {"from_attributes": True}


class InvestigationRead(BaseModel):
    id: UUID
    case_id: UUID
    title: str
    hypothesis: str
    status: InvestigationStatus
    lead_id: UUID | None
    findings: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class EvidenceRead(BaseModel):
    id: UUID
    case_id: UUID
    kind: EvidenceKind
    status: EvidenceStatus
    source: str
    summary: str
    content: dict[str, Any]
    evidence_metadata: dict[str, Any] = Field(serialization_alias="metadata")
    tags: list[str]
    confidence: int
    version: int
    version_group_id: UUID
    previous_version_id: UUID | None
    observed_at: datetime | None
    created_by_id: UUID
    producer_agent: str | None
    producer_attribution: str
    created_at: datetime

    model_config = {"from_attributes": True}


class CaseRead(BaseModel):
    id: UUID
    title: str
    description: str
    severity: Severity
    status: CaseStatus
    created_by_id: UUID
    assigned_to_id: UUID | None
    closed_at: datetime | None
    closed_by_id: UUID | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class CaseDetail(CaseRead):
    evidence: list[EvidenceRead]
    investigations: list[InvestigationRead] = []
