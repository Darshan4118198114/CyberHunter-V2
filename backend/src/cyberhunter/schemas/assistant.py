from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field


class EvidenceCitation(BaseModel):
    evidence_id: UUID
    summary: str
    source: str
    confidence: int


class InvestigationSummary(BaseModel):
    case_id: UUID
    investigation_id: UUID | None
    title: str
    executive_summary: str
    risk_level: str
    risk_score: int
    key_observations: list[str]
    supporting_evidence: list[EvidenceCitation]
    generated_at: datetime


class SuspiciousActivityExplanation(BaseModel):
    case_id: UUID
    explanation: str
    reasoning_steps: list[str]
    supporting_evidence: list[EvidenceCitation]


class InvestigationPathSuggestion(BaseModel):
    title: str
    rationale: str
    supporting_evidence_ids: list[UUID]
    analyst_actions: list[str]


class NextStepPrediction(BaseModel):
    predicted_step: str
    confidence: int = Field(ge=0, le=100)
    reasoning: str
    supporting_evidence: list[EvidenceCitation]


class DefensiveRecommendation(BaseModel):
    action: Literal[
        "isolate_endpoint",
        "block_ip_or_domain",
        "disable_account",
        "quarantine_file",
    ]
    target: str
    priority: str
    reasoning: str
    supporting_evidence: list[EvidenceCitation]
    requires_human_approval: bool = True


class AttackDnaMatch(BaseModel):
    historical_case_id: UUID
    historical_case_title: str
    similarity_score: int = Field(ge=0, le=100)
    shared_observables: dict[str, str]
    shared_tags: list[str]
    supporting_evidence_ids: list[UUID]
    explanation: str


class ReportArtifact(BaseModel):
    case_id: UUID
    format: Literal["json", "html", "pdf"]
    filename: str
    content_type: str
    content: dict[str, Any] | str
