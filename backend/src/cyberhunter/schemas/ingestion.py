from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from cyberhunter.domain.enums import IngestionStatus, TelemetryFormat, TelemetrySource


class IngestionRead(BaseModel):
    id: UUID
    case_id: UUID | None
    source_type: TelemetrySource
    file_format: TelemetryFormat
    filename: str
    status: IngestionStatus
    total_records: int
    accepted_records: int
    rejected_records: int
    errors: list[dict[str, Any]]
    created_by_id: UUID
    created_at: datetime
    completed_at: datetime | None

    model_config = {"from_attributes": True}


class PluginRead(BaseModel):
    name: str
    source_type: TelemetrySource
    supported_formats: list[TelemetryFormat]
    description: str


class NormalizedTelemetryRead(BaseModel):
    event_type: str
    timestamp: datetime | None
    source: str
    summary: str
    confidence: int = Field(ge=0, le=100)
    tags: list[str]
    metadata: dict[str, Any]
