from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel

from cyberhunter.domain.enums import IOCType, ThreatIntelProviderType


class IOCRead(BaseModel):
    id: UUID
    ioc_type: IOCType
    value: str
    normalized_value: str
    source: str
    confidence: int
    first_seen_at: datetime | None
    last_seen_at: datetime | None
    context: dict[str, Any]
    evidence_id: UUID | None
    case_id: UUID | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class IOCExtractionResult(BaseModel):
    case_id: UUID
    extracted_iocs: list[IOCRead]


class MitreTechniqueRead(BaseModel):
    technique_id: str
    name: str
    tactic: str
    description: str

    model_config = {"from_attributes": True}


class MitreMatrixCell(BaseModel):
    tactic: str
    techniques: list[MitreTechniqueRead]


class AffectedAssetRead(BaseModel):
    asset_type: str
    value: str
    case_ids: list[UUID]
    risk: str
    supporting_ioc_ids: list[UUID]


class ThreatIntelPluginRead(BaseModel):
    name: str
    provider_type: ThreatIntelProviderType
    description: str


class IntelEnrichmentRead(BaseModel):
    provider: str
    provider_type: ThreatIntelProviderType
    risk: str
    confidence: int
    attributes: dict[str, str]
