from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

SearchIndex = Literal["cases", "evidence", "observations", "iocs"]


def default_search_indexes() -> list[SearchIndex]:
    return ["cases", "evidence", "observations", "iocs"]


class AdvancedSearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=500)
    indexes: list[SearchIndex] = Field(
        default_factory=default_search_indexes,
        min_length=1,
        max_length=4,
    )
    case_id: UUID | None = None
    limit: int = Field(default=25, ge=1, le=100)


class AdvancedSearchHit(BaseModel):
    index: str
    id: str
    score: float
    title: str
    excerpt: str
    case_id: UUID | None
    source: dict[str, Any]


class AdvancedSearchResponse(BaseModel):
    query: str
    backend: str
    hits: list[AdvancedSearchHit]


class PluginRecord(BaseModel):
    name: str
    category: str
    description: str
    status: str
    capabilities: list[str]


class RuntimeConfiguration(BaseModel):
    app_name: str
    environment: str
    rate_limit_requests: int
    rate_limit_window_seconds: int
    global_rate_limit_requests: int
    global_rate_limit_window_seconds: int
    cache_ttl_seconds: int
    max_upload_bytes: int
    integrations: dict[str, str]
    security: dict[str, Any]


class DashboardMetric(BaseModel):
    label: str
    value: int | str
    detail: str


class RoleDashboard(BaseModel):
    role: str
    generated_at: datetime
    metrics: list[DashboardMetric]
    work_queue: list[dict[str, Any]]


class AuditEventRead(BaseModel):
    id: UUID
    actor_id: UUID | None
    action: str
    resource_type: str
    resource_id: str | None
    request_id: str | None
    ip_address: str | None
    event_metadata: dict[str, Any] = Field(serialization_alias="metadata")
    created_at: datetime

    model_config = {"from_attributes": True}
