"""Live Security Event Detection, Deduplication, Risk Scoring, and Incident Correlation."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cyberhunter.core.realtime import event_bus
from cyberhunter.domain.enums import (
    AttackCategory,
    DataEnvironment,
    EventClassification,
    IncidentStatus,
    Severity,
    TelemetrySource,
)
from cyberhunter.infrastructure.models import (
    Incident,
    SecurityEvent,
    TelemetrySourceHealth,
    User,
)
from cyberhunter.schemas.soc import LiveTelemetryEventItem

logger = logging.getLogger(__name__)

_SQLI_RE = re.compile(
    r"(union\s+select|'\s*or\s+'?1'?\s*=\s*'?1|;\s*drop\s+table|<script>|"
    r"\.\./\.\./|/etc/passwd|cmd\.exe|;\s*cat\s+/etc/)",
    re.IGNORECASE,
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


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


def _is_external_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        parsed = ip_address(ip_str.strip())
        if parsed.is_unspecified or parsed.is_multicast:
            return False
        return not any(parsed in net for net in _INTERNAL_NETWORKS)
    except ValueError:
        return False


class SecurityEventService:
    """Normalizes, deduplicates, scores, correlates, and emits live security events."""

    def __init__(self, db: Session):
        self.db = db

    def ingest_events(
        self,
        items: list[LiveTelemetryEventItem],
        *,
        case_id: UUID | None = None,
        environment: DataEnvironment = DataEnvironment.live,
        actor: User | None = None,
    ) -> tuple[list[SecurityEvent], int, list[UUID], float]:
        started = time.perf_counter()
        created_events: list[SecurityEvent] = []
        deduplicated = 0
        incident_ids: list[UUID] = []
        source_counts: dict[str, int] = defaultdict(int)

        # Track in-batch frequencies for brute-force & port-scan detection
        auth_fail_by_src: dict[str, int] = defaultdict(int)
        ports_by_src: dict[str, set[int]] = defaultdict(set)
        for item in items:
            raw_text = self._combined_text(item)
            if any(tok in raw_text for tok in ("failed password", "login failed", "logon failed", "authentication failure", "invalid user")):
                if item.src_ip:
                    auth_fail_by_src[item.src_ip] += 1
            if item.src_ip and item.dest_port:
                ports_by_src[item.src_ip].add(item.dest_port)

        # Also check recent DB window (last 15 minutes) for historical burst correlation
        window_start = datetime.now(UTC) - timedelta(minutes=15)
        recent_events = list(
            self.db.scalars(
                select(SecurityEvent).where(SecurityEvent.timestamp >= window_start).limit(500)
            )
        )
        for prev in recent_events:
            if prev.src_ip and prev.attack_category in {
                AttackCategory.suspicious_auth,
                AttackCategory.brute_force,
            }:
                auth_fail_by_src[prev.src_ip] += 1
            if prev.src_ip and prev.dest_port:
                ports_by_src[prev.src_ip].add(prev.dest_port)

        for item in items:
            effective_env = item.environment or environment
            fingerprint = self._fingerprint(item, effective_env)
            existing = self.db.scalar(
                select(SecurityEvent).where(SecurityEvent.event_fingerprint == fingerprint)
            )
            if existing is not None:
                deduplicated += 1
                continue

            analysis = self._analyze_event(
                item,
                src_auth_fails=auth_fail_by_src.get(item.src_ip or "", 0),
                src_distinct_ports=len(ports_by_src.get(item.src_ip or "", set())),
            )

            event = SecurityEvent(
                event_fingerprint=fingerprint,
                case_id=case_id,
                environment=effective_env,
                classification=analysis["classification"],
                attack_category=analysis["attack_category"],
                source_type=item.source_type,
                detection_source=item.detection_source or f"{item.source_type.value}-detector",
                timestamp=item.timestamp or datetime.now(UTC),
                src_ip=item.src_ip,
                dest_ip=item.dest_ip,
                src_port=item.src_port,
                dest_port=item.dest_port,
                protocol=item.protocol,
                hostname=item.hostname,
                username=item.username,
                process_name=item.process_name,
                domain=item.domain,
                file_hash=item.file_hash,
                mitre_technique_id=analysis["mitre_technique_id"],
                mitre_tactic=analysis["mitre_tactic"],
                severity=analysis["severity"],
                confidence=analysis["confidence"],
                risk_score=analysis["risk_score"],
                risk_explanation=analysis["risk_explanation"],
                evidence_summary=item.summary,
                raw_payload=item.raw or {"summary": item.summary, "event_type": item.event_type},
                normalized_observables=self._observables_dict(item),
                response_status="unreviewed",
                rule_id=analysis["rule_id"],
            )
            self.db.add(event)
            self.db.flush()

            # Correlate potential attacks / confirmed incidents into Incident lifecycle
            if event.classification in {
                EventClassification.potential_attack,
                EventClassification.confirmed_incident,
            }:
                incident = self._correlate_to_incident(event, actor=actor)
                if incident is not None:
                    event.incident_id = incident.id
                    if incident.id not in incident_ids:
                        incident_ids.append(incident.id)

            created_events.append(event)
            source_counts[item.source_type.value] += 1

        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        for source_name, count in source_counts.items():
            self._record_source_health(source_name, count, int(latency_ms))

        self.db.flush()

        for evt in created_events:
            event_bus.publish(
                "security_event.detected",
                {
                    "id": str(evt.id),
                    "timestamp": evt.timestamp.isoformat(),
                    "environment": evt.environment.value,
                    "classification": evt.classification.value,
                    "attack_category": evt.attack_category.value,
                    "severity": evt.severity.value,
                    "risk_score": evt.risk_score,
                    "confidence": evt.confidence,
                    "src_ip": evt.src_ip,
                    "dest_ip": evt.dest_ip,
                    "hostname": evt.hostname,
                    "mitre_technique_id": evt.mitre_technique_id,
                    "evidence_summary": evt.evidence_summary,
                    "latency_ms": latency_ms,
                },
            )
        for inc_id in incident_ids:
            event_bus.publish(
                "incident.updated",
                {"incident_id": str(inc_id), "latency_ms": latency_ms},
            )

        return created_events, deduplicated, incident_ids, latency_ms

    def list_events(
        self,
        *,
        classification: EventClassification | None = None,
        attack_category: AttackCategory | None = None,
        severity: Severity | None = None,
        environment: DataEnvironment | None = None,
        source_type: TelemetrySource | None = None,
        query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[SecurityEvent]:
        stmt = select(SecurityEvent)
        if classification is not None:
            stmt = stmt.where(SecurityEvent.classification == classification)
        if attack_category is not None:
            stmt = stmt.where(SecurityEvent.attack_category == attack_category)
        if severity is not None:
            stmt = stmt.where(SecurityEvent.severity == severity)
        if environment is not None:
            stmt = stmt.where(SecurityEvent.environment == environment)
        if source_type is not None:
            stmt = stmt.where(SecurityEvent.source_type == source_type)
        if query:
            q = f"%{query.strip()}%"
            stmt = stmt.where(
                SecurityEvent.evidence_summary.ilike(q)
                | SecurityEvent.src_ip.ilike(q)
                | SecurityEvent.dest_ip.ilike(q)
                | SecurityEvent.hostname.ilike(q)
                | SecurityEvent.username.ilike(q)
                | SecurityEvent.domain.ilike(q)
                | SecurityEvent.process_name.ilike(q)
                | SecurityEvent.file_hash.ilike(q)
            )
        stmt = stmt.order_by(SecurityEvent.timestamp.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt))

    def _analyze_event(
        self,
        item: LiveTelemetryEventItem,
        *,
        src_auth_fails: int,
        src_distinct_ports: int,
    ) -> dict[str, Any]:
        text = self._combined_text(item)
        cmd = (item.command_line or "").lower()
        proc = (item.process_name or "").lower()
        domain = (item.domain or "").lower()
        factors: list[dict[str, Any]] = []
        category = AttackCategory.other
        mitre_id: str | None = None
        mitre_tactic: str | None = None
        rule_id: str | None = None
        confidence = 55

        def add_factor(name: str, weight: int, detail: str, reliability: int = 85) -> None:
            factors.append(
                {"factor": name, "weight": weight, "detail": detail, "reliability": reliability}
            )

        # 1. Ransomware indicators
        if any(tok in text for tok in ("ransomware", "vssadmin delete shadows", "shadow copies", "wbadmin delete", "bcdedit /set")):
            category = AttackCategory.ransomware
            mitre_id, mitre_tactic, rule_id = "T1486", "Impact", "CH-IMP-001"
            confidence = 92
            add_factor("ransomware_behavior", 55, "Shadow copy deletion or ransomware activity observed.", 92)

        # 2. Credential Access / Privilege Escalation
        elif any(tok in text for tok in ("mimikatz", "lsass", "credential dumping", "sekurlsa", "procdump -ma lsass")):
            category = AttackCategory.privilege_escalation
            mitre_id, mitre_tactic, rule_id = "T1003", "Credential Access", "CH-CRED-001"
            confidence = 90
            add_factor("credential_dumping", 50, "Credential access / LSASS memory dumping indicator detected.", 90)

        elif any(tok in text for tok in ("sudo:", "privilege escalation", "uac bypass", "sedebugprivilege", "pkexec", "su: authentication failure")):
            category = AttackCategory.privilege_escalation
            mitre_id, mitre_tactic, rule_id = "T1548", "Privilege Escalation", "CH-PRIV-001"
            confidence = 78
            add_factor("privilege_escalation", 40, "Privilege elevation command or abuse mechanism observed.", 82)

        # 3. Suspicious Process Execution
        elif (
            ("powershell" in proc or "powershell" in cmd)
            and any(tok in cmd for tok in (" -enc", "encodedcommand", "frombase64string", "invoke-expression", "downloadstring", "iex(", "-nop -w hidden"))
        ) or any(tok in cmd for tok in ("certutil -urlcache", "mshta http", "rundll32", "regsvr32 /s /n /u", "bash -i >& /dev/tcp", "curl ", "| sh")):
            category = AttackCategory.suspicious_process
            mitre_id, mitre_tactic, rule_id = "T1059.001" if "powershell" in text else "T1059.004", "Execution", "CH-EXEC-001"
            confidence = 88
            add_factor("suspicious_execution", 45, "Obfuscated, encoded, or living-off-the-land execution command observed.", 88)

        # 4. Phishing macro / Office child spawn
        elif any(p in text for p in ("winword.exe", "excel.exe", "outlook.exe")) and any(c in text for c in ("powershell", "cmd.exe", "wscript", "mshta")):
            category = AttackCategory.phishing
            mitre_id, mitre_tactic, rule_id = "T1566", "Initial Access", "CH-PHISH-001"
            confidence = 85
            add_factor("office_child_spawn", 45, "Office/email client spawned a script or command interpreter.", 85)

        # 5. C2 Indicators & Malware Activity
        elif any(tok in text for tok in ("command and control", "c2", "beacon", "cobalt", "meterpreter", "sliver")):
            category = AttackCategory.c2_indicator
            mitre_id, mitre_tactic, rule_id = "T1071.001", "Command and Control", "CH-C2-001"
            confidence = 86
            add_factor("c2_signature", 48, "Command-and-control beaconing or framework signature detected.", 86)

        elif any(tok in text for tok in ("malware", "trojan", "backdoor", "exploit", "dropper")):
            category = AttackCategory.malware_activity
            mitre_id, mitre_tactic, rule_id = "T1204", "Execution", "CH-MAL-001"
            confidence = 82
            add_factor("malware_indicator", 44, "Malware or exploit indicator matched in telemetry.", 82)

        # 6. Web Application Attacks
        elif _SQLI_RE.search(text) or any(tok in text for tok in ("sql injection", "sqli", "xss", "path traversal", "rce attempt")):
            category = AttackCategory.web_attack
            mitre_id, mitre_tactic, rule_id = "T1190", "Initial Access", "CH-WEB-001"
            confidence = 84
            add_factor("web_exploit_payload", 42, "Web exploit payload (SQLi/XSS/traversal/RCE) detected.", 84)

        # 7. DNS Tunneling Indicators
        elif item.source_type == TelemetrySource.dns or "dns" in item.event_type.lower():
            first_label = domain.split(".")[0] if domain else ""
            entropy = _shannon_entropy(first_label)
            qtype = str(item.raw.get("qtype") or item.raw.get("qtype_name") or "").upper()
            if len(first_label) >= 36 or entropy >= 3.7 or (qtype in {"TXT", "NULL"} and len(first_label) >= 18):
                category = AttackCategory.dns_tunneling
                mitre_id, mitre_tactic, rule_id = "T1071.004", "Command and Control", "CH-DNS-001"
                confidence = 80
                add_factor(
                    "dns_tunneling_anomaly",
                    40,
                    f"High-entropy/long DNS subdomain label (len={len(first_label)}, entropy={entropy:.2f}, qtype={qtype or 'A'}).",
                    80,
                )

        # 8. Data Exfiltration Indicators
        elif (item.bytes_out is not None and item.bytes_out >= 10_000_000 and _is_external_ip(item.dest_ip)) or any(
            tok in text for tok in ("exfiltration", "rclone", "mega.nz", "scp -r")
        ):
            category = AttackCategory.data_exfiltration
            mitre_id, mitre_tactic, rule_id = "T1041", "Exfiltration", "CH-EXFIL-001"
            confidence = 80
            add_factor("data_exfiltration", 42, "Large outbound transfer to external IP or exfiltration tooling observed.", 80)

        # 9. Lateral Movement
        elif (
            item.dest_port in {445, 3389, 5985, 5986}
            and item.src_ip
            and item.dest_ip
            and not _is_external_ip(item.src_ip)
            and not _is_external_ip(item.dest_ip)
        ) or any(tok in text for tok in ("psexec", "wmiexec", "smbexec", "lateral movement", "pass-the-hash")):
            category = AttackCategory.lateral_movement
            mitre_id, mitre_tactic, rule_id = "T1021", "Lateral Movement", "CH-LAT-001"
            confidence = 78
            add_factor("lateral_movement", 38, "Internal administrative remote service or lateral movement tool observed.", 78)

        # 10. Port Scan & Network Reconnaissance
        elif src_distinct_ports >= 4 or any(tok in text for tok in ("port scan", "nmap", "masscan", "syn scan", "sequential scan")):
            category = AttackCategory.port_scan
            mitre_id, mitre_tactic, rule_id = "T1046", "Discovery", "CH-SCAN-001"
            confidence = 82 if src_distinct_ports >= 4 else 76
            add_factor(
                "port_scan_pattern",
                38 if src_distinct_ports >= 4 else 34,
                f"Multi-port probing detected ({src_distinct_ports} distinct destination ports from source).",
                82,
            )

        elif any(tok in text for tok in ("reconnaissance", "enumeration", "directory brute", "nikto", "gobuster")):
            category = AttackCategory.network_recon
            mitre_id, mitre_tactic, rule_id = "T1595", "Reconnaissance", "CH-RECON-001"
            confidence = 72
            add_factor("reconnaissance", 32, "Active scanning or service enumeration indicator detected.", 75)

        # 11. Brute-force & Suspicious Authentication
        elif any(tok in text for tok in ("failed password", "login failed", "logon failed", "authentication failure", "invalid user", "brute force")):
            if src_auth_fails >= 3 or "brute force" in text:
                category = AttackCategory.brute_force
                mitre_id, mitre_tactic, rule_id = "T1110", "Credential Access", "CH-AUTH-001"
                confidence = 85
                add_factor(
                    "brute_force_threshold",
                    42,
                    f"Repeated authentication failures ({max(src_auth_fails, 3)} attempts observed from source).",
                    85,
                )
            else:
                category = AttackCategory.suspicious_auth
                mitre_id, mitre_tactic, rule_id = "T1078", "Defense Evasion", "CH-AUTH-002"
                confidence = 65
                add_factor("auth_failure", 25, "Single authentication failure or invalid user login attempt.", 70)

        # 12. Port Anomaly / Firewall Drop
        elif any(tok in text for tok in ("port_opened", "baseline_violation", "unexpected service")):
            category = AttackCategory.port_anomaly
            mitre_id, mitre_tactic, rule_id = "T1046", "Discovery", "CH-PORT-001"
            confidence = 80
            add_factor("port_baseline_anomaly", 35, "Unexpected listening service or baseline violation detected.", 80)

        elif item.source_type == TelemetrySource.firewall and "drop" in text or "deny" in text:
            category = AttackCategory.network_recon
            mitre_id, mitre_tactic, rule_id = "T1595", "Reconnaissance", "CH-FW-001"
            confidence = 60
            add_factor("firewall_blocked_traffic", 22, "Perimeter firewall blocked inbound/outbound connection attempt.", 75)

        # Context modifiers (external IP + high-risk port)
        if item.dest_ip and _is_external_ip(item.dest_ip) and category != AttackCategory.other:
            add_factor("external_endpoint", 12, f"Communication involves external IP {item.dest_ip}.", 80)
        if item.dest_port in {4444, 1337, 6667, 9001, 31337}:
            add_factor("suspicious_port", 18, f"Traffic targets non-standard port {item.dest_port}.", 78)
            if category == AttackCategory.other:
                category = AttackCategory.c2_indicator
                mitre_id, mitre_tactic, rule_id = "T1071", "Command and Control", "CH-NET-PORT"

        # Corroboration check: if existing events in DB for same host/src_ip exist in last 30 mins
        if item.src_ip or item.hostname:
            recent_related = self.db.scalar(
                select(func.count(SecurityEvent.id)).where(
                    SecurityEvent.timestamp >= datetime.now(UTC) - timedelta(minutes=30),
                    (SecurityEvent.src_ip == item.src_ip) if item.src_ip else (SecurityEvent.hostname == item.hostname),
                    SecurityEvent.classification != EventClassification.observed_event,
                )
            ) or 0
            if recent_related >= 2 and factors:
                add_factor(
                    "temporal_corroboration",
                    18,
                    f"Corroborated by {recent_related} prior suspicious events on the same entity in 30m.",
                    88,
                )
                confidence = min(98, confidence + 10)

        risk_score = min(100, sum(f["weight"] for f in factors))
        if not factors:
            add_factor("baseline_telemetry", 10, "Normal observed telemetry event with no attack indicators.", 75)
            risk_score = 10

        # Distinguish observed vs suspicious vs potential attack vs confirmed incident
        if risk_score >= 70 or (risk_score >= 55 and len(factors) >= 2 and confidence >= 85):
            classification = EventClassification.confirmed_incident
        elif risk_score >= 45:
            classification = EventClassification.potential_attack
        elif risk_score >= 25:
            classification = EventClassification.suspicious_activity
        else:
            classification = EventClassification.observed_event

        if risk_score >= 75:
            severity = Severity.critical
        elif risk_score >= 55:
            severity = Severity.high
        elif risk_score >= 30:
            severity = Severity.medium
        else:
            severity = Severity.low

        return {
            "classification": classification,
            "attack_category": category,
            "mitre_technique_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "rule_id": rule_id,
            "severity": severity,
            "confidence": confidence,
            "risk_score": risk_score,
            "risk_explanation": factors,
        }

    def _correlate_to_incident(
        self, event: SecurityEvent, *, actor: User | None = None
    ) -> Incident | None:
        # Look for an open/new/investigating incident on the same host, src_ip, or case_id within 4 hours
        cutoff = datetime.now(UTC) - timedelta(hours=4)
        candidates = list(
            self.db.scalars(
                select(Incident).where(
                    Incident.status.in_([IncidentStatus.new, IncidentStatus.investigating]),
                    Incident.last_observed_at >= cutoff,
                    Incident.environment == event.environment,
                )
            )
        )
        matched: Incident | None = None
        for inc in candidates:
            assets = {str(a.get("value", "")).lower() for a in inc.affected_assets if isinstance(a, dict)}
            if event.hostname and event.hostname.lower() in assets:
                matched = inc
                break
            if event.src_ip and event.src_ip.lower() in assets:
                matched = inc
                break
            if event.case_id and inc.case_id == event.case_id:
                matched = inc
                break

        asset_entries: list[dict[str, Any]] = []
        if event.hostname:
            asset_entries.append({"type": "host", "value": event.hostname})
        if event.src_ip:
            asset_entries.append({"type": "src_ip", "value": event.src_ip})
        if event.dest_ip:
            asset_entries.append({"type": "dest_ip", "value": event.dest_ip})
        if event.username:
            asset_entries.append({"type": "user", "value": event.username})

        if matched is not None:
            matched.last_observed_at = max(matched.last_observed_at, event.timestamp)
            if str(event.id) not in matched.related_alert_ids:
                matched.related_alert_ids = [*matched.related_alert_ids, str(event.id)]
            if event.evidence_id and str(event.evidence_id) not in matched.evidence_ids:
                matched.evidence_ids = [*matched.evidence_ids, str(event.evidence_id)]
            if event.mitre_technique_id and event.mitre_technique_id not in matched.mitre_techniques:
                matched.mitre_techniques = [*matched.mitre_techniques, event.mitre_technique_id]
            existing_pairs = {(a.get("type"), a.get("value")) for a in matched.affected_assets if isinstance(a, dict)}
            merged_assets = list(matched.affected_assets)
            for a in asset_entries:
                if (a["type"], a["value"]) not in existing_pairs:
                    merged_assets.append(a)
            matched.affected_assets = merged_assets
            matched.risk_score = max(matched.risk_score, event.risk_score)
            matched.confidence = max(matched.confidence, event.confidence)
            if self._severity_rank(event.severity) > self._severity_rank(matched.severity):
                matched.severity = event.severity
            return matched

        # Generate unique incident key INC-YYYY-NNNN
        count = self.db.scalar(select(func.count(Incident.id))) or 0
        key = f"INC-{datetime.now(UTC).year}-{count + 1:04d}"
        while self.db.scalar(select(Incident.id).where(Incident.incident_key == key)) is not None:
            count += 1
            key = f"INC-{datetime.now(UTC).year}-{count + 1:04d}"

        incident = Incident(
            incident_key=key,
            title=f"{event.attack_category.value.replace('_', ' ').title()} on {event.hostname or event.dest_ip or event.src_ip or 'monitored asset'}",
            description=event.evidence_summary,
            severity=event.severity,
            status=IncidentStatus.new,
            environment=event.environment,
            case_id=event.case_id,
            first_observed_at=event.timestamp,
            last_observed_at=event.timestamp,
            affected_assets=asset_entries,
            related_alert_ids=[str(event.id)],
            evidence_ids=[str(event.evidence_id)] if event.evidence_id else [],
            mitre_techniques=[event.mitre_technique_id] if event.mitre_technique_id else [],
            risk_score=event.risk_score,
            confidence=event.confidence,
            created_by_id=actor.id if actor else None,
        )
        self.db.add(incident)
        self.db.flush()
        event_bus.publish(
            "incident.created",
            {
                "incident_id": str(incident.id),
                "incident_key": incident.incident_key,
                "title": incident.title,
                "severity": incident.severity.value,
                "environment": incident.environment.value,
            },
        )
        return incident

    def _record_source_health(self, source_name: str, count: int, latency_ms: int) -> None:
        health = self.db.get(TelemetrySourceHealth, source_name)
        now = datetime.now(UTC)
        if health is None:
            health = TelemetrySourceHealth(
                source_name=source_name,
                status="healthy",
                last_ingestion_at=now,
                last_latency_ms=latency_ms,
                events_ingested=count,
                error_count=0,
            )
            self.db.add(health)
        else:
            health.status = "healthy"
            health.last_ingestion_at = now
            health.last_latency_ms = latency_ms
            health.events_ingested += count

    def _fingerprint(self, item: LiveTelemetryEventItem, env: DataEnvironment) -> str:
        canonical = json.dumps(
            {
                "env": env.value,
                "src_type": item.source_type.value,
                "ts": item.timestamp.isoformat() if item.timestamp else "",
                "src_ip": item.src_ip,
                "dest_ip": item.dest_ip,
                "dest_port": item.dest_port,
                "host": item.hostname,
                "user": item.username,
                "summary": item.summary,
                "raw": item.raw,
            },
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _combined_text(self, item: LiveTelemetryEventItem) -> str:
        return " ".join(
            [
                item.summary,
                item.event_type,
                item.process_name or "",
                item.command_line or "",
                item.domain or "",
                json.dumps(item.raw, sort_keys=True, default=str),
            ]
        ).lower()

    def _observables_dict(self, item: LiveTelemetryEventItem) -> dict[str, Any]:
        obs: dict[str, Any] = {}
        for k, v in (
            ("src_ip", item.src_ip),
            ("dest_ip", item.dest_ip),
            ("src_port", item.src_port),
            ("dest_port", item.dest_port),
            ("protocol", item.protocol),
            ("host", item.hostname),
            ("user", item.username),
            ("process", item.process_name),
            ("command_line", item.command_line),
            ("domain", item.domain),
            ("file_hash", item.file_hash),
            ("bytes_out", item.bytes_out),
        ):
            if v is not None and v != "":
                obs[k] = v
        return obs

    @staticmethod
    def _severity_rank(sev: Severity) -> int:
        return {Severity.low: 1, Severity.medium: 2, Severity.high: 3, Severity.critical: 4}[sev]
