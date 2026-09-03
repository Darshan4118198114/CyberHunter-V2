"""Defensive Response Engine Integration.

Provides defensive recommendation generation and safe manual response execution
hooks for suspicious exposed network services.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from uuid import UUID


class ResponseActionType(StrEnum):
    block_network_access = "BLOCK_NETWORK_ACCESS"
    isolate_host = "ISOLATE_HOST"
    stop_process = "STOP_PROCESS"
    disable_service = "DISABLE_SERVICE"
    create_firewall_rule = "CREATE_FIREWALL_RULE"
    quarantine_endpoint = "QUARANTINE_ENDPOINT"


@dataclass(frozen=True)
class DefensiveRecommendation:
    action_type: ResponseActionType
    title: str
    rationale: str
    target_host: str
    target_port: int
    target_protocol: str
    target_process: str
    requires_approval: bool = True
    suggested_command: str | None = None


class ResponseEngine:
    """Generates defensive response recommendations based on exposure anomalies."""

    def generate_recommendations(
        self,
        hostname: str,
        protocol: str,
        port: int,
        address: str,
        process_name: str,
        process_id: int | None,
        risk_score: int,
        is_baseline_violation: bool,
    ) -> list[DefensiveRecommendation]:
        recommendations: list[DefensiveRecommendation] = []

        if risk_score >= 75 or is_baseline_violation:
            recommendations.append(
                DefensiveRecommendation(
                    action_type=ResponseActionType.create_firewall_rule,
                    title=f"Restrict Inbound Access to Port {port}/{protocol.upper()}",
                    rationale=(
                        f"Port {port}/{protocol.upper()} is broadly accessible on {address} with "
                        f"a high risk score of {risk_score}. Restrict access to authorized management subnets."
                    ),
                    target_host=hostname,
                    target_port=port,
                    target_protocol=protocol,
                    target_process=process_name,
                    suggested_command=(
                        f"iptables -A INPUT -p {protocol.lower()} --dport {port} -s 127.0.0.1 -j ACCEPT; "
                        f"iptables -A INPUT -p {protocol.lower()} --dport {port} -j DROP"
                    ),
                )
            )

        if process_id and risk_score >= 70:
            recommendations.append(
                DefensiveRecommendation(
                    action_type=ResponseActionType.stop_process,
                    title=f"Terminate Unauthorized Process '{process_name}' (PID {process_id})",
                    rationale=(
                        f"Process '{process_name}' is listening unexpectedly on {address}:{port}. "
                        "Terminating the process eliminates immediate attack surface exposure."
                    ),
                    target_host=hostname,
                    target_port=port,
                    target_protocol=protocol,
                    target_process=process_name,
                    suggested_command=f"kill -9 {process_id}",
                )
            )

        return recommendations
