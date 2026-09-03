"""Transparent, Explainable Risk Scoring Engine.

Calculates a deterministic 0–100 risk score and provides itemized,
human-readable rationales for every risk factor.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cyberhunter.domain.enums import (
    BaselineStatus,
    ExposureLevel,
    PortProtocol,
    RiskLevel,
)
from cyberhunter.ports.collector import DiscoveredSocket
from cyberhunter.ports.service_mapper import ServiceIdentity

SUSPICIOUS_PROCESS_PATTERNS = (
    "nc",
    "ncat",
    "netcat",
    "socat",
    "mimikatz",
    "meterpreter",
    "beacon",
    "sliver",
    "chisel",
    "ngrok",
    "c2",
    "backdoor",
    "xmrig",
)


@dataclass(frozen=True)
class RiskEvaluation:
    risk_score: int
    risk_level: RiskLevel
    reasons: list[str] = field(default_factory=list)


class RiskEngine:
    """Computes transparent risk scores for host network exposure."""

    def evaluate_risk(
        self,
        sock: DiscoveredSocket,
        service: ServiceIdentity,
        exposure: ExposureLevel,
        baseline_status: BaselineStatus,
        is_new_port: bool = False,
    ) -> RiskEvaluation:
        score = 0
        reasons: list[str] = []

        # 1. Baseline violation or unexpected port
        if baseline_status == BaselineStatus.violation:
            score += 30
            reasons.append("+30 Explicit security baseline violation")
        elif baseline_status == BaselineStatus.unexpected:
            score += 20
            reasons.append("+20 Unexpected port outside host baseline")

        # 2. New port detection
        if is_new_port:
            score += 15
            reasons.append("+15 Newly opened listening endpoint")

        # 3. Broad network binding
        if exposure in (ExposureLevel.network_accessible, ExposureLevel.internet_exposed):
            score += 20
            reasons.append(f"+20 Broad network interface binding ({sock.address})")
        elif exposure == ExposureLevel.unknown:
            score += 10
            reasons.append("+10 Unverified reachability binding")

        # 4. Sensitive service exposed
        if service.is_sensitive:
            score += 20
            reasons.append(f"+20 Sensitive service exposed ({service.service_name})")

        # 5. Process ownership credibility
        proc_lower = sock.process_name.lower().replace(".exe", "").strip()
        if any(pat in proc_lower for pat in SUSPICIOUS_PROCESS_PATTERNS):
            score += 35
            reasons.append(f"+35 Suspicious process identified ({sock.process_name})")
        elif sock.process_name in ("UNKNOWN", "", "?"):
            score += 15
            reasons.append("+15 Unknown/unverified process ownership")

        # 6. Unencrypted plaintext protocols
        if sock.protocol == PortProtocol.tcp and sock.port in (21, 23, 80, 110, 143, 389, 5900):
            score += 10
            reasons.append(f"+10 Unencrypted plaintext protocol (port {sock.port})")

        # Cap score between 0 and 100
        final_score = max(0, min(100, score))

        if final_score >= 75:
            level = RiskLevel.critical
        elif final_score >= 50:
            level = RiskLevel.high
        elif final_score >= 25:
            level = RiskLevel.medium
        else:
            level = RiskLevel.low

        if not reasons:
            reasons.append("+0 Normal baseline approved local service")

        return RiskEvaluation(
            risk_score=final_score,
            risk_level=level,
            reasons=reasons,
        )
