"""Baseline and State Change Comparator Engine.

Tracks persistent expected port baselines, compares current snapshots with
historical host observations, and generates structured change events
(PORT_OPENED, PORT_CLOSED, SERVICE_CHANGED, PROCESS_CHANGED, BINDING_CHANGED,
EXPOSURE_CHANGED, BASELINE_VIOLATION).
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cyberhunter.domain.enums import (
    BaselineStatus,
    PortEventType,
    PortProtocol,
    ServiceConfidence,
    Severity,
)
from cyberhunter.ports.collector import DiscoveredSocket
from cyberhunter.ports.exposure import classify_exposure
from cyberhunter.ports.service_mapper import ServiceIdentity


@dataclass
class BaselineRule:
    protocol: PortProtocol
    port: int
    address_pattern: str | None = None
    process_name_pattern: str | None = None
    service_name: str | None = None
    is_allowed: bool = True
    description: str = ""


@dataclass
class PortChangeEvent:
    event_type: PortEventType
    protocol: PortProtocol
    port: int
    address: str
    process_name: str
    process_id: int | None
    service_name: str
    severity: Severity
    risk_score: int
    old_value: dict[str, Any] | None = None
    new_value: dict[str, Any] | None = None
    details: dict[str, Any] = field(default_factory=dict)
    event_time: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class StateDiff:
    new_sockets: list[tuple[DiscoveredSocket, ServiceIdentity, BaselineStatus]] = field(default_factory=list)
    closed_observations: list[Any] = field(default_factory=list)
    changed_sockets: list[tuple[Any, DiscoveredSocket, ServiceIdentity, list[PortEventType], BaselineStatus]] = field(default_factory=list)
    unchanged_observations: list[tuple[Any, DiscoveredSocket, ServiceIdentity, BaselineStatus]] = field(default_factory=list)
    generated_events: list[PortChangeEvent] = field(default_factory=list)


class BaselineEngine:
    """Evaluates port bindings against security baseline rules."""

    def evaluate_socket(
        self,
        sock: DiscoveredSocket,
        service: ServiceIdentity,
        baselines: list[BaselineRule],
    ) -> BaselineStatus:
        if not baselines:
            # If no baselines are configured yet, mark as expected for common ports, unclassified for others
            return BaselineStatus.unclassified

        matching_rule: BaselineRule | None = None
        for rule in baselines:
            if rule.protocol != sock.protocol or rule.port != sock.port:
                continue
            if rule.address_pattern and not fnmatch.fnmatch(sock.address, rule.address_pattern):
                continue
            if rule.process_name_pattern and not fnmatch.fnmatch(
                sock.process_name.lower(), rule.process_name_pattern.lower()
            ):
                continue
            matching_rule = rule
            break

        if matching_rule is None:
            return BaselineStatus.unexpected

        if matching_rule.is_allowed:
            return BaselineStatus.approved
        return BaselineStatus.violation

    def diff_host_state(
        self,
        current_sockets: list[DiscoveredSocket],
        previous_observations: list[Any],  # list of PortObservation ORM instances
        service_map: dict[tuple[PortProtocol, str, int], ServiceIdentity],
        baselines: list[BaselineRule],
    ) -> StateDiff:
        diff = StateDiff()
        prev_by_key = {
            (obs.protocol, obs.port): obs
            for obs in previous_observations
            if getattr(obs, "is_active", True)
        }
        current_by_key = {
            (sock.protocol, sock.port): sock
            for sock in current_sockets
        }

        # 1. Check current sockets against previous state
        for key, sock in current_by_key.items():
            service = service_map.get((sock.protocol, sock.address, sock.port)) or ServiceIdentity(
                service_name=sock.process_name,
                confidence=ServiceConfidence.probable if sock.process_name != "UNKNOWN" else ServiceConfidence.unknown,
            )
            baseline_status = self.evaluate_socket(sock, service, baselines)

            if key not in prev_by_key:
                # NEW PORT
                diff.new_sockets.append((sock, service, baseline_status))
                severity = (
                    Severity.high
                    if baseline_status in (BaselineStatus.violation, BaselineStatus.unexpected)
                    else Severity.low
                )
                diff.generated_events.append(
                    PortChangeEvent(
                        event_type=PortEventType.port_opened,
                        protocol=sock.protocol,
                        port=sock.port,
                        address=sock.address,
                        process_name=sock.process_name,
                        process_id=sock.process_id,
                        service_name=service.service_name,
                        severity=severity,
                        risk_score=60 if severity == Severity.high else 20,
                        new_value={
                            "address": sock.address,
                            "process": sock.process_name,
                            "service": service.service_name,
                            "baseline": baseline_status.value,
                        },
                        details={"reason": f"New listening port {sock.port}/{sock.protocol.value.upper()} detected ({baseline_status.value})"},
                    )
                )
                if baseline_status in (BaselineStatus.violation, BaselineStatus.unexpected):
                    diff.generated_events.append(
                        PortChangeEvent(
                            event_type=PortEventType.baseline_violation,
                            protocol=sock.protocol,
                            port=sock.port,
                            address=sock.address,
                            process_name=sock.process_name,
                            process_id=sock.process_id,
                            service_name=service.service_name,
                            severity=Severity.high,
                            risk_score=70,
                            new_value={"baseline": baseline_status.value},
                            details={"reason": f"Listening port {sock.port}/{sock.protocol.value.upper()} is not approved in host baseline"},
                        )
                    )

            else:
                # EXISTING PORT -> check for property changes
                prev_obs = prev_by_key[key]
                changes: list[PortEventType] = []

                # Address/Binding changed
                if prev_obs.address != sock.address:
                    changes.append(PortEventType.binding_changed)
                    old_exp = classify_exposure(prev_obs.address)
                    new_exp = classify_exposure(sock.address)
                    if old_exp != new_exp:
                        changes.append(PortEventType.exposure_changed)
                    diff.generated_events.append(
                        PortChangeEvent(
                            event_type=PortEventType.binding_changed,
                            protocol=sock.protocol,
                            port=sock.port,
                            address=sock.address,
                            process_name=sock.process_name,
                            process_id=sock.process_id,
                            service_name=service.service_name,
                            severity=Severity.medium if sock.address == "0.0.0.0" else Severity.low,
                            risk_score=55 if sock.address == "0.0.0.0" else 25,
                            old_value={"address": prev_obs.address},
                            new_value={"address": sock.address},
                            details={"reason": f"Binding changed from {prev_obs.address} to {sock.address}"},
                        )
                    )

                # Process changed
                if (
                    prev_obs.process_name != "UNKNOWN"
                    and sock.process_name != "UNKNOWN"
                    and prev_obs.process_name.lower() != sock.process_name.lower()
                ):
                    changes.append(PortEventType.process_changed)
                    diff.generated_events.append(
                        PortChangeEvent(
                            event_type=PortEventType.process_changed,
                            protocol=sock.protocol,
                            port=sock.port,
                            address=sock.address,
                            process_name=sock.process_name,
                            process_id=sock.process_id,
                            service_name=service.service_name,
                            severity=Severity.medium,
                            risk_score=50,
                            old_value={"process": prev_obs.process_name},
                            new_value={"process": sock.process_name},
                            details={"reason": f"Owning process changed from {prev_obs.process_name} to {sock.process_name}"},
                        )
                    )

                # Service changed
                if (
                    prev_obs.service_name != "UNKNOWN"
                    and service.service_name != "UNKNOWN"
                    and prev_obs.service_name.lower() != service.service_name.lower()
                ):
                    changes.append(PortEventType.service_changed)
                    diff.generated_events.append(
                        PortChangeEvent(
                            event_type=PortEventType.service_changed,
                            protocol=sock.protocol,
                            port=sock.port,
                            address=sock.address,
                            process_name=sock.process_name,
                            process_id=sock.process_id,
                            service_name=service.service_name,
                            severity=Severity.medium,
                            risk_score=45,
                            old_value={"service": prev_obs.service_name},
                            new_value={"service": service.service_name},
                            details={"reason": f"Service changed from {prev_obs.service_name} to {service.service_name}"},
                        )
                    )

                if changes:
                    diff.changed_sockets.append((prev_obs, sock, service, changes, baseline_status))
                else:
                    diff.unchanged_observations.append((prev_obs, sock, service, baseline_status))

        # 2. Check for closed ports
        for key, prev_obs in prev_by_key.items():
            if key not in current_by_key:
                diff.closed_observations.append(prev_obs)
                diff.generated_events.append(
                    PortChangeEvent(
                        event_type=PortEventType.port_closed,
                        protocol=prev_obs.protocol,
                        port=prev_obs.port,
                        address=prev_obs.address,
                        process_name=prev_obs.process_name,
                        process_id=prev_obs.process_id,
                        service_name=prev_obs.service_name,
                        severity=Severity.low,
                        risk_score=10,
                        old_value={"address": prev_obs.address, "state": prev_obs.state.value},
                        new_value={"state": "closed"},
                        details={"reason": f"Port {prev_obs.port}/{prev_obs.protocol.value.upper()} closed or no longer listening"},
                    )
                )

        return diff
