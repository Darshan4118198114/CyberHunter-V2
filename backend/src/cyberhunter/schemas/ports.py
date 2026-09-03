"""Pydantic API Schemas for Port Intelligence Engine."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from cyberhunter.domain.enums import (
    BaselineStatus,
    ExposureLevel,
    PortAlertType,
    PortEventType,
    PortProtocol,
    PortState,
    RiskLevel,
    ServiceConfidence,
    Severity,
)


class HostRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    hostname: str
    os_type: str
    os_release: str
    ip_addresses: list[str]
    agent_version: str
    role: str | None = None
    host_metadata: dict[str, Any] = Field(default_factory=dict, serialization_alias="metadata")
    last_seen_at: datetime
    created_at: datetime



class PortObservationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    host_id: UUID
    protocol: PortProtocol
    address: str
    port: int
    ip_version: int
    state: PortState
    process_id: int | None = None
    process_name: str
    executable_path: str | None = None
    process_user: str | None = None
    parent_process: str | None = None
    service_name: str
    service_confidence: ServiceConfidence
    service_version: str | None = None
    exposure: ExposureLevel
    risk_level: RiskLevel
    risk_score: int
    risk_reasons: list[str]
    baseline_status: BaselineStatus
    is_active: bool
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime


class PortEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    host_id: UUID
    event_type: PortEventType
    protocol: PortProtocol
    port: int
    address: str
    process_name: str
    process_id: int | None = None
    service_name: str
    severity: Severity
    risk_score: int
    old_value: dict[str, Any] | None = None
    new_value: dict[str, Any] | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    event_time: datetime
    created_at: datetime


class PortAlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    host_id: UUID
    event_id: UUID | None = None
    alert_type: PortAlertType
    severity: Severity
    title: str
    description: str
    is_acknowledged: bool
    acknowledged_by_id: UUID | None = None
    acknowledged_at: datetime | None = None
    created_at: datetime


class PortBaselineRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    host_id: UUID | None = None
    role: str | None = None
    protocol: PortProtocol
    port: int
    address_pattern: str | None = None
    process_name_pattern: str | None = None
    service_name: str | None = None
    is_allowed: bool
    description: str
    expires_at: datetime | None = None
    created_by_id: UUID | None = None
    created_at: datetime


class PortBaselineCreate(BaseModel):
    host_id: UUID | None = None
    role: str | None = None
    protocol: PortProtocol = PortProtocol.tcp
    port: int = Field(ge=1, le=65535)
    address_pattern: str | None = None
    process_name_pattern: str | None = None
    service_name: str | None = None
    is_allowed: bool = True
    description: str = Field(default="", max_length=500)
    expires_at: datetime | None = None


class PortOverviewMetrics(BaseModel):
    total_hosts: int
    total_listening_ports: int
    tcp_ports: int
    udp_ports: int
    new_ports_24h: int
    unexpected_ports: int
    high_risk_ports: int
    critical_risk_ports: int
    unknown_services: int
    unacknowledged_alerts: int


class DiscoveredSocketInput(BaseModel):
    protocol: PortProtocol
    address: str
    port: int
    ip_version: int = 4
    state: PortState = PortState.listening
    process_id: int | None = None
    process_name: str = "UNKNOWN"
    executable_path: str | None = None
    process_user: str | None = None
    parent_process: str | None = None


class PortScanSubmitRequest(BaseModel):
    hostname: str | None = None
    os_type: str | None = None
    os_release: str | None = None
    ip_addresses: list[str] | None = None
    role: str | None = None
    sockets: list[DiscoveredSocketInput] | None = None


class PortScanResult(BaseModel):
    host_id: UUID
    hostname: str
    scanned_sockets_count: int
    active_ports_count: int
    new_ports_detected: int
    closed_ports_detected: int
    alerts_generated: int
    ports: list[PortObservationRead]
