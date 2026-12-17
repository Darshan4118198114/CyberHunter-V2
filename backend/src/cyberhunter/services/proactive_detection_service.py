"""Proactive Behavioral Anomaly Detection and Developing Threat Assessment."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.domain.enums import AttackCategory, EventClassification, RiskLevel
from cyberhunter.infrastructure.models import PortObservation, SecurityEvent
from cyberhunter.schemas.soc import DevelopingThreatChain, ProactiveThreatAssessmentRead

KILL_CHAIN_STAGE_ORDER: dict[str, tuple[int, str]] = {
    AttackCategory.network_recon.value: (1, "Reconnaissance"),
    AttackCategory.port_scan.value: (1, "Reconnaissance"),
    AttackCategory.phishing.value: (2, "Initial Access"),
    AttackCategory.web_attack.value: (2, "Initial Access"),
    AttackCategory.brute_force.value: (3, "Credential Access / Auth"),
    AttackCategory.suspicious_auth.value: (3, "Credential Access / Auth"),
    AttackCategory.suspicious_process.value: (4, "Execution"),
    AttackCategory.malware_activity.value: (4, "Execution"),
    AttackCategory.privilege_escalation.value: (5, "Privilege Escalation"),
    AttackCategory.lateral_movement.value: (6, "Lateral Movement"),
    AttackCategory.c2_indicator.value: (7, "Command & Control"),
    AttackCategory.dns_tunneling.value: (7, "Command & Control"),
    AttackCategory.data_exfiltration.value: (8, "Exfiltration"),
    AttackCategory.ransomware.value: (9, "Impact"),
}


_INTERNAL_NETWORKS = (
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("100.64.0.0/10"),
    ip_network("::1/128"),
    ip_network("fc00::/7"),
    ip_network("fe80::/10"),
)


def _is_external(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        parsed = ip_address(ip_str.strip())
        if parsed.is_unspecified or parsed.is_multicast:
            return False
        return not any(parsed in net for net in _INTERNAL_NETWORKS)
    except ValueError:
        return False


class ProactiveDetectionService:
    """Identifies behavioral anomalies and multi-stage developing intrusions early."""

    def __init__(self, db: Session):
        self.db = db

    def assess_proactive_threats(self, window_hours: int = 24) -> ProactiveThreatAssessmentRead:
        since = datetime.now(UTC) - timedelta(hours=window_hours)
        events = list(
            self.db.scalars(
                select(SecurityEvent)
                .where(SecurityEvent.timestamp >= since)
                .order_by(SecurityEvent.timestamp.asc())
            )
        )

        # Group events by primary target entity (hostname, src_ip, or dest_ip)
        by_entity: dict[str, list[SecurityEvent]] = defaultdict(list)
        for ev in events:
            key = ev.hostname or ev.src_ip or ev.dest_ip or ev.username
            if key:
                by_entity[key].append(ev)

        chains: list[DevelopingThreatChain] = []
        for entity, entity_events in by_entity.items():
            stages_seen: list[tuple[int, str]] = []
            mitres: list[str] = []
            event_ids: list[UUID] = []
            max_risk = 0
            for ev in entity_events:
                stage = KILL_CHAIN_STAGE_ORDER.get(ev.attack_category.value)
                if stage and stage not in stages_seen:
                    stages_seen.append(stage)
                if ev.mitre_technique_id and ev.mitre_technique_id not in mitres:
                    mitres.append(ev.mitre_technique_id)
                if ev.classification != EventClassification.observed_event:
                    event_ids.append(ev.id)
                max_risk = max(max_risk, ev.risk_score)

            stages_seen.sort(key=lambda s: s[0])
            stage_names = [s[1] for s in stages_seen]
            if len(stage_names) < 2 and max_risk < 65:
                continue

            cumulative = min(100, max_risk + (len(stage_names) - 1) * 15)
            risk_level = (
                RiskLevel.critical
                if cumulative >= 75
                else (RiskLevel.high if cumulative >= 55 else RiskLevel.medium)
            )
            confidence = min(92, 50 + len(stage_names) * 12 + min(len(event_ids), 4) * 5)

            recommendations = self._preventive_actions_for(entity, entity_events, stage_names)
            chains.append(
                DevelopingThreatChain(
                    chain_id=f"CHAIN-{abs(hash(entity)) % 100000:05d}",
                    target_entity=entity,
                    stages_observed=stage_names or ["Single High-Risk Signal"],
                    mitre_techniques=mitres,
                    cumulative_risk_score=cumulative,
                    risk_level=risk_level,
                    confidence=confidence,
                    explanation=(
                        f"Observed {len(entity_events)} events across {len(stage_names)} kill-chain "
                        f"stage(s) ({' -> '.join(stage_names) or 'elevated risk'}) targeting {entity}."
                    ),
                    supporting_event_ids=event_ids[:20],
                    recommended_actions=recommendations,
                )
            )

        chains.sort(key=lambda c: c.cumulative_risk_score, reverse=True)

        # Behavioral anomalies (unusual login fanout, high outbound volume, risky listening ports)
        anomalies = self._detect_behavioral_anomalies(events)

        preventive_recs = [
            rec
            for chain in chains[:5]
            for rec in chain.recommended_actions
        ]

        posture = "elevated"
        if any(c.risk_level == RiskLevel.critical for c in chains):
            posture = "critical"
        elif chains or anomalies:
            posture = "guarded"
        else:
            posture = "nominal"

        return ProactiveThreatAssessmentRead(
            generated_at=datetime.now(UTC),
            overall_posture=posture,
            active_chains=chains[:20],
            anomalies=anomalies,
            preventive_recommendations=preventive_recs[:15],
        )

    def _detect_behavioral_anomalies(self, events: list[SecurityEvent]) -> list[dict[str, Any]]:
        anomalies: list[dict[str, Any]] = []
        users_by_src: dict[str, set[str]] = defaultdict(set)
        srcs_by_user: dict[str, set[str]] = defaultdict(set)
        external_dests_by_host: dict[str, set[str]] = defaultdict(set)

        for ev in events:
            if ev.src_ip and ev.username:
                users_by_src[ev.src_ip].add(ev.username)
                srcs_by_user[ev.username].add(ev.src_ip)
            if ev.hostname and ev.dest_ip and _is_external(ev.dest_ip):
                external_dests_by_host[ev.hostname].add(ev.dest_ip)

        for src_ip, users in users_by_src.items():
            if len(users) >= 3:
                anomalies.append(
                    {
                        "anomaly_type": "credential_spraying_fanout",
                        "entity": src_ip,
                        "detail": f"Source IP {src_ip} targeted {len(users)} distinct usernames.",
                        "severity": "high",
                    }
                )
        for user, srcs in srcs_by_user.items():
            if len(srcs) >= 3:
                anomalies.append(
                    {
                        "anomaly_type": "multi_source_authentication",
                        "entity": user,
                        "detail": f"Username '{user}' authenticated from {len(srcs)} distinct source IPs.",
                        "severity": "medium",
                    }
                )
        for host, dests in external_dests_by_host.items():
            if len(dests) >= 4:
                anomalies.append(
                    {
                        "anomaly_type": "unusual_outbound_fanout",
                        "entity": host,
                        "detail": f"Host '{host}' initiated connections to {len(dests)} distinct external IPs.",
                        "severity": "medium",
                    }
                )

        # Include unexpected high-risk listening ports
        risky_ports = list(
            self.db.scalars(
                select(PortObservation).where(
                    PortObservation.is_active.is_(True),
                    PortObservation.risk_score >= 50,
                )
            )
        )
        for p in risky_ports[:10]:
            anomalies.append(
                {
                    "anomaly_type": "high_risk_listening_port",
                    "entity": f"{p.address}:{p.port}/{p.protocol.value}",
                    "detail": f"Listening process '{p.process_name}' ({p.service_name}) scored {p.risk_score}/100.",
                    "severity": p.risk_level.value,
                }
            )

        return anomalies

    def _preventive_actions_for(
        self, entity: str, events: list[SecurityEvent], stages: list[str]
    ) -> list[dict[str, Any]]:
        recs: list[dict[str, Any]] = []
        external_ips = {ev.src_ip for ev in events if _is_external(ev.src_ip)} | {
            ev.dest_ip for ev in events if _is_external(ev.dest_ip)
        }
        for ip in sorted(ip for ip in external_ips if ip)[:2]:
            recs.append(
                {
                    "action_type": "block_ip",
                    "target": ip,
                    "rationale": f"Contain external IP {ip} linked to developing chain on {entity}.",
                    "requires_approval": True,
                }
            )
        if any("Execution" in s or "Impact" in s or "Lateral Movement" in s for s in stages):
            recs.append(
                {
                    "action_type": "isolate_endpoint",
                    "target": entity,
                    "rationale": f"Isolate {entity} to prevent lateral spread or impact stage execution.",
                    "requires_approval": True,
                }
            )
        recs.append(
            {
                "action_type": "collect_forensics",
                "target": entity,
                "rationale": f"Preserve volatile process, network, and auth telemetry for {entity}.",
                "requires_approval": False,
            }
        )
        return recs
