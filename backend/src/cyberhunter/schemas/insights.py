from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from cyberhunter.domain.enums import RiskLevel
from cyberhunter.schemas.detection import TimelineEvent
from cyberhunter.schemas.graph import GraphResult


class ConfidenceFactorRead(BaseModel):
    label: str
    contribution: int = Field(ge=0, le=100)
    detail: str
    evidence_ids: list[UUID] = Field(default_factory=list)


class AgentAssessmentRead(BaseModel):
    agent_name: str
    verdict: Literal["agree", "review", "insufficient_data"]
    confidence: int = Field(ge=0, le=100)
    rationale: str
    evidence_ids: list[UUID] = Field(default_factory=list)


class AgentConsensusRead(BaseModel):
    proposition: str
    agreeing_agents: int = Field(ge=0)
    total_agents: int = Field(ge=1)
    percentage: int = Field(ge=0, le=100)
    agents: list[AgentAssessmentRead]


class MitreTechniqueFindingRead(BaseModel):
    technique_id: str
    name: str
    tactic: str
    description: str
    evidence_ids: list[UUID] = Field(default_factory=list)
    observation_ids: list[UUID] = Field(default_factory=list)
    confidence: int = Field(ge=0, le=100)
    rationale: str


class EvidenceProvenanceRead(BaseModel):
    evidence_id: UUID
    producer_agent: str | None
    producer_attribution: Literal["persisted", "inferred_from_source", "unknown"]
    source: str
    summary: str
    confidence: int = Field(ge=0, le=100)
    observed_at: datetime | None
    created_at: datetime
    created_by_id: UUID


class EvidenceChainStepRead(BaseModel):
    step: int = Field(ge=1)
    title: str
    description: str
    agent_name: str
    evidence_ids: list[UUID] = Field(default_factory=list)
    observation_ids: list[UUID] = Field(default_factory=list)


class InsightMethodologyRead(BaseModel):
    version: str
    description: str
    data_freshness: datetime | None


class CaseInsightsRead(BaseModel):
    case_id: UUID
    generated_at: datetime
    confidence_score: int = Field(ge=0, le=100)
    confidence_label: str
    confidence_factors: list[ConfidenceFactorRead]
    threat_score: int = Field(ge=0, le=100)
    threat_level: RiskLevel
    threat_factors: list[str]
    agent_consensus: AgentConsensusRead
    mitre_techniques: list[MitreTechniqueFindingRead]
    timeline: list[TimelineEvent]
    evidence_provenance: list[EvidenceProvenanceRead]
    reasoning_trace: list[EvidenceChainStepRead]
    knowledge_graph: GraphResult
    methodology: InsightMethodologyRead
