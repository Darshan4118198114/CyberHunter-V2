"""Alert Generator and Deduplication Engine.

Generates actionable alerts for network exposure anomalies while enforcing
cooldowns and state deduplication to prevent notification flooding.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from uuid import UUID

from cyberhunter.domain.enums import (
    BaselineStatus,
    ExposureLevel,
    PortAlertType,
    PortEventType,
    PortProtocol,
    RiskLevel,
    Severity,
)
from cyberhunter.ports.baseline import PortChangeEvent


@dataclass
class GeneratedAlert:
    alert_type: PortAlertType
    severity: Severity
    title: str
    description: str
    event: PortChangeEvent | None = None


class AlertDeduplicator:
    """Manages alert deduplication keys and cooldown periods."""

    def __init__(self, cooldown_seconds: int = 3600):
        self.cooldown_seconds = cooldown_seconds
        # (host_id, protocol, port, alert_type) -> last_alert_time
        self._alert_timestamps: dict[tuple[UUID, PortProtocol, int, PortAlertType], float] = {}

    def should_alert(
        self,
        host_id: UUID,
        protocol: PortProtocol,
        port: int,
        alert_type: PortAlertType,
        force: bool = False,
    ) -> bool:
        if force:
            return True
        key = (host_id, protocol, port, alert_type)
        now = time.time()
        last_time = self._alert_timestamps.get(key)
        if last_time is None or (now - last_time) >= self.cooldown_seconds:
            self._alert_timestamps[key] = now
            return True
        return False

    def build_alerts_from_events(
        self,
        host_id: UUID,
        events: list[PortChangeEvent],
    ) -> list[GeneratedAlert]:
        alerts: list[GeneratedAlert] = []

        for evt in events:
            # 1. Baseline violation
            if evt.event_type == PortEventType.baseline_violation:
                if self.should_alert(host_id, evt.protocol, evt.port, PortAlertType.baseline_violation):
                    alerts.append(
                        GeneratedAlert(
                            alert_type=PortAlertType.baseline_violation,
                            severity=Severity.high,
                            title=f"Baseline Violation: Port {evt.port}/{evt.protocol.value.upper()}",
                            description=(
                                f"An unauthorized or unexpected service '{evt.service_name}' was detected "
                                f"listening on {evt.address}:{evt.port} (Process: {evt.process_name})."
                            ),
                            event=evt,
                        )
                    )

            # 2. New port opened
            elif evt.event_type == PortEventType.port_opened:
                if self.should_alert(host_id, evt.protocol, evt.port, PortAlertType.new_port_detected):
                    alerts.append(
                        GeneratedAlert(
                            alert_type=PortAlertType.new_port_detected,
                            severity=evt.severity,
                            title=f"New Port Detected: {evt.port}/{evt.protocol.value.upper()}",
                            description=(
                                f"Newly opened listening port {evt.port}/{evt.protocol.value.upper()} "
                                f"bound to {evt.address} by process '{evt.process_name}' ({evt.service_name})."
                            ),
                            event=evt,
                        )
                    )

            # 3. Binding changed (e.g. localhost -> 0.0.0.0)
            elif evt.event_type == PortEventType.binding_changed:
                if self.should_alert(host_id, evt.protocol, evt.port, PortAlertType.binding_changed):
                    old_addr = evt.old_value.get("address", "unknown") if evt.old_value else "unknown"
                    alerts.append(
                        GeneratedAlert(
                            alert_type=PortAlertType.binding_changed,
                            severity=evt.severity,
                            title=f"Exposure Changed: Port {evt.port}/{evt.protocol.value.upper()}",
                            description=(
                                f"Binding address for service '{evt.service_name}' shifted from "
                                f"{old_addr} to {evt.address}, modifying network accessibility."
                            ),
                            event=evt,
                        )
                    )

            # 4. Service / Process changed
            elif evt.event_type in (PortEventType.service_changed, PortEventType.process_changed):
                alert_type = (
                    PortAlertType.service_changed
                    if evt.event_type == PortEventType.service_changed
                    else PortAlertType.suspicious_process_listening
                )
                if self.should_alert(host_id, evt.protocol, evt.port, alert_type):
                    alerts.append(
                        GeneratedAlert(
                            alert_type=alert_type,
                            severity=evt.severity,
                            title=f"Service Transition on Port {evt.port}/{evt.protocol.value.upper()}",
                            description=(
                                f"Port {evt.port}/{evt.protocol.value.upper()} owner modified: "
                                f"Process '{evt.process_name}' running service '{evt.service_name}'."
                            ),
                            event=evt,
                        )
                    )


        return alerts
