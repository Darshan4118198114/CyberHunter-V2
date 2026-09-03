from typing import Any

from pydantic import BaseModel


class GraphNode(BaseModel):
    id: str
    label: str
    type: str
    properties: dict[str, Any]


class GraphRelationship(BaseModel):
    id: str
    source: str
    target: str
    type: str
    properties: dict[str, Any]


class GraphResult(BaseModel):
    nodes: list[GraphNode]
    relationships: list[GraphRelationship]
    truncated: bool = False
    total_nodes: int | None = None
    total_relationships: int | None = None


class GraphSyncResult(BaseModel):
    case_id: str
    synced_nodes: int
    synced_relationships: int


class CampaignRead(BaseModel):
    campaign_key: str
    observable_type: str
    observable_value: str
    case_ids: list[str]
    evidence_ids: list[str]
    description: str
