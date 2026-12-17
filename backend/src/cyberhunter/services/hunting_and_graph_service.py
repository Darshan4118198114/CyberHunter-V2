"""Threat Hunting, Attack Timeline, Attack Graph, and Probabilistic Attribution Services."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import EvidenceStatus
from cyberhunter.infrastructure.models import (
    IOC,
    Evidence,
    Incident,
    Observation,
    PortEvent,
    ResponseAction,
    SavedHuntQuery,
    SecurityEvent,
    ThreatIntelRecord,
    User,
)
from cyberhunter.schemas.graph import GraphNode, GraphRelationship, GraphResult
from cyberhunter.schemas.soc import (
    HuntQueryRequest,
    HuntResult,
    ProbabilisticAttributionRead,
    SavedHuntQueryCreate,
    SecurityEventRead,
    ThreatClusterCandidate,
)

# Reference threat behavior profiles used alongside historical case/incident matching.
# Matches are strictly probabilistic hypotheses with explicit uncertainty and contradictions.
THREAT_CLUSTER_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "cluster_id": "CLUSTER-EXT-BF",
        "cluster_name": "Opportunistic Credential Access & Brute-Force Automation",
        "ttps": {"T1110", "T1078", "T1046", "T1595"},
        "categories": {"brute_force", "port_scan", "network_recon", "suspicious_auth"},
        "description": "High-volume internet scanning and credential stuffing against exposed auth services.",
    },
    {
        "cluster_id": "CLUSTER-PSH-C2",
        "cluster_name": "Scripted Execution & Commodity C2 Intrusion Cluster",
        "ttps": {"T1059.001", "T1566", "T1071.001", "T1204", "T1041"},
        "categories": {"suspicious_process", "phishing", "c2_indicator", "malware_activity", "data_exfiltration"},
        "description": "Phishing or script-driven execution followed by HTTP/HTTPS C2 staging.",
    },
    {
        "cluster_id": "CLUSTER-LATERAL-CRED",
        "cluster_name": "Hands-On-Keyboard Lateral Movement & Credential Harvesting",
        "ttps": {"T1003", "T1021", "T1548", "T1059.001", "T1486"},
        "categories": {"privilege_escalation", "lateral_movement", "ransomware"},
        "description": "Internal credential dumping, privilege elevation, and remote service movement.",
    },
    {
        "cluster_id": "CLUSTER-COVERT-DNS",
        "cluster_name": "Covert DNS Tunneling / Exfiltration Channel",
        "ttps": {"T1071.004", "T1041"},
        "categories": {"dns_tunneling", "data_exfiltration"},
        "description": "High-entropy subdomain tunneling or TXT-based command and exfiltration channel.",
    },
)


class ThreatHuntingService:
    """Structured threat hunting across security events, IOCs, and incidents."""

    def __init__(self, db: Session):
        self.db = db

    def hunt(self, req: HuntQueryRequest) -> HuntResult:
        stmt = select(SecurityEvent)
        if req.event_id:
            stmt = stmt.where(SecurityEvent.id == req.event_id)
        if req.ip:
            ip_val = req.ip.strip()
            stmt = stmt.where(or_(SecurityEvent.src_ip == ip_val, SecurityEvent.dest_ip == ip_val))
        if req.domain:
            stmt = stmt.where(SecurityEvent.domain.ilike(f"%{req.domain.strip()}%"))
        if req.file_hash:
            stmt = stmt.where(SecurityEvent.file_hash.ilike(f"%{req.file_hash.strip()}%"))
        if req.username:
            stmt = stmt.where(SecurityEvent.username.ilike(f"%{req.username.strip()}%"))
        if req.hostname:
            stmt = stmt.where(SecurityEvent.hostname.ilike(f"%{req.hostname.strip()}%"))
        if req.process_name:
            stmt = stmt.where(SecurityEvent.process_name.ilike(f"%{req.process_name.strip()}%"))
        if req.severity:
            stmt = stmt.where(SecurityEvent.severity == req.severity)
        if req.environment:
            stmt = stmt.where(SecurityEvent.environment == req.environment)
        if req.date_from:
            stmt = stmt.where(SecurityEvent.timestamp >= req.date_from)
        if req.date_to:
            stmt = stmt.where(SecurityEvent.timestamp <= req.date_to)
        if req.query:
            q = f"%{req.query.strip()}%"
            stmt = stmt.where(
                SecurityEvent.evidence_summary.ilike(q)
                | SecurityEvent.src_ip.ilike(q)
                | SecurityEvent.dest_ip.ilike(q)
                | SecurityEvent.domain.ilike(q)
                | SecurityEvent.hostname.ilike(q)
                | SecurityEvent.username.ilike(q)
                | SecurityEvent.process_name.ilike(q)
                | SecurityEvent.file_hash.ilike(q)
                | SecurityEvent.mitre_technique_id.ilike(q)
            )

        events = list(
            self.db.scalars(stmt.order_by(SecurityEvent.timestamp.desc()).limit(req.limit))
        )

        # Correlate related IOCs, Incidents, and pivot entities
        indicators: set[str] = set()
        incident_ids: set[UUID] = set()
        entity_counts: dict[tuple[str, str], int] = defaultdict(int)
        for ev in events:
            if ev.incident_id:
                incident_ids.add(ev.incident_id)
            for kind, val in (
                ("src_ip", ev.src_ip),
                ("dest_ip", ev.dest_ip),
                ("hostname", ev.hostname),
                ("username", ev.username),
                ("domain", ev.domain),
                ("process", ev.process_name),
                ("file_hash", ev.file_hash),
            ):
                if val:
                    indicators.add(val.lower())
                    entity_counts[(kind, val)] += 1

        if req.ip:
            indicators.add(req.ip.strip().lower())
        if req.domain:
            indicators.add(req.domain.strip().lower())
        if req.file_hash:
            indicators.add(req.file_hash.strip().lower())

        related_iocs: list[dict[str, Any]] = []
        if indicators:
            iocs = list(
                self.db.scalars(
                    select(IOC).where(IOC.normalized_value.in_(list(indicators)[:100])).limit(50)
                )
            )
            related_iocs = [
                {
                    "id": str(i.id),
                    "ioc_type": i.ioc_type.value,
                    "value": i.value,
                    "confidence": i.confidence,
                    "case_id": str(i.case_id) if i.case_id else None,
                }
                for i in iocs
            ]

        related_incidents: list[dict[str, Any]] = []
        if incident_ids:
            incidents = list(
                self.db.scalars(select(Incident).where(Incident.id.in_(list(incident_ids))))
            )
            related_incidents = [
                {
                    "id": str(inc.id),
                    "incident_key": inc.incident_key,
                    "title": inc.title,
                    "severity": inc.severity.value,
                    "status": inc.status.value,
                    "risk_score": inc.risk_score,
                }
                for inc in incidents
            ]

        correlated_entities = [
            {"entity_type": k, "value": v, "event_count": cnt}
            for (k, v), cnt in sorted(entity_counts.items(), key=lambda x: -x[1])[:20]
        ]

        return HuntResult(
            total_matches=len(events),
            security_events=[SecurityEventRead.model_validate(e) for e in events],
            related_iocs=related_iocs,
            related_incidents=related_incidents,
            correlated_entities=correlated_entities,
        )

    def list_saved_queries(self) -> list[SavedHuntQuery]:
        return list(
            self.db.scalars(select(SavedHuntQuery).order_by(SavedHuntQuery.created_at.desc()))
        )

    def create_saved_query(self, payload: SavedHuntQueryCreate, actor: User) -> SavedHuntQuery:
        saved = SavedHuntQuery(
            name=payload.name,
            description=payload.description,
            query_params=payload.query_params,
            is_shared=payload.is_shared,
            created_by_id=actor.id,
        )
        self.db.add(saved)
        self.db.flush()
        return saved

    def delete_saved_query(self, query_id: UUID) -> None:
        item = self.db.get(SavedHuntQuery, query_id)
        if item is None:
            raise DomainError("Hunt query not found", "The saved hunt query does not exist.", 404)
        self.db.delete(item)
        self.db.flush()


class AttackTimelineAndGraphService:
    """Chronological attack timelines and evidence-derived attack relationship graphs."""

    def __init__(self, db: Session):
        self.db = db

    def build_global_or_incident_timeline(
        self,
        *,
        incident_id: UUID | None = None,
        case_id: UUID | None = None,
        limit: int = 150,
    ) -> list[dict[str, Any]]:
        timeline: list[dict[str, Any]] = []

        sec_stmt = select(SecurityEvent)
        if incident_id:
            sec_stmt = sec_stmt.where(SecurityEvent.incident_id == incident_id)
        elif case_id:
            sec_stmt = sec_stmt.where(SecurityEvent.case_id == case_id)
        for ev in self.db.scalars(sec_stmt.order_by(SecurityEvent.timestamp.desc()).limit(limit)):
            timeline.append(
                {
                    "id": str(ev.id),
                    "stream": "security_event",
                    "occurred_at": ev.timestamp.isoformat(),
                    "title": f"[{ev.attack_category.value}] {ev.evidence_summary}",
                    "detail": f"src={ev.src_ip or '-'} dst={ev.dest_ip or '-'} host={ev.hostname or '-'} user={ev.username or '-'}",
                    "severity": ev.severity.value,
                    "classification": ev.classification.value,
                    "mitre_technique_id": ev.mitre_technique_id,
                    "source": ev.detection_source,
                    "environment": ev.environment.value,
                }
            )

        if incident_id is None:
            ev_stmt = select(Evidence).where(Evidence.status == EvidenceStatus.active)
            if case_id:
                ev_stmt = ev_stmt.where(Evidence.case_id == case_id)
            for item in self.db.scalars(ev_stmt.order_by(Evidence.created_at.desc()).limit(60)):
                timeline.append(
                    {
                        "id": str(item.id),
                        "stream": "evidence",
                        "occurred_at": (item.observed_at or item.created_at).isoformat(),
                        "title": item.summary,
                        "detail": f"Source: {item.source} (confidence {item.confidence}%)",
                        "severity": "medium",
                        "classification": "observed_event",
                        "mitre_technique_id": None,
                        "source": item.producer_agent or item.source,
                        "environment": "live",
                    }
                )

            obs_stmt = select(Observation)
            if case_id:
                obs_stmt = obs_stmt.where(Observation.case_id == case_id)
            for obs in self.db.scalars(obs_stmt.order_by(Observation.observed_at.desc()).limit(40)):
                timeline.append(
                    {
                        "id": str(obs.id),
                        "stream": "observation",
                        "occurred_at": obs.observed_at.isoformat(),
                        "title": obs.value,
                        "detail": f"Observation source: {obs.source}",
                        "severity": "medium",
                        "classification": "suspicious_activity",
                        "mitre_technique_id": None,
                        "source": obs.source,
                        "environment": "live",
                    }
                )

            for pe in self.db.scalars(select(PortEvent).order_by(PortEvent.event_time.desc()).limit(30)):
                timeline.append(
                    {
                        "id": str(pe.id),
                        "stream": "port_event",
                        "occurred_at": pe.event_time.isoformat(),
                        "title": f"Port {pe.port}/{pe.protocol.value.upper()} {pe.event_type.value}",
                        "detail": f"Process {pe.process_name} ({pe.service_name}) on {pe.address}",
                        "severity": pe.severity.value,
                        "classification": "suspicious_activity",
                        "mitre_technique_id": "T1046",
                        "source": "port-intelligence-engine",
                        "environment": "live",
                    }
                )

        resp_stmt = select(ResponseAction)
        if incident_id:
            resp_stmt = resp_stmt.where(ResponseAction.incident_id == incident_id)
        elif case_id:
            resp_stmt = resp_stmt.where(ResponseAction.case_id == case_id)
        for ra in self.db.scalars(resp_stmt.order_by(ResponseAction.requested_at.desc()).limit(40)):
            timeline.append(
                {
                    "id": str(ra.id),
                    "stream": "response_action",
                    "occurred_at": (ra.executed_at or ra.requested_at).isoformat(),
                    "title": f"Response [{ra.status.value}]: {ra.action_type.value} -> {ra.target}",
                    "detail": ra.rationale,
                    "severity": "info",
                    "classification": "response",
                    "mitre_technique_id": None,
                    "source": ra.integration_adapter,
                    "environment": "live",
                }
            )

        timeline.sort(key=lambda x: x["occurred_at"])
        return timeline

    def build_attack_graph(
        self,
        *,
        incident_id: UUID | None = None,
        case_id: UUID | None = None,
        limit: int = 80,
    ) -> GraphResult:
        """Constructs an evidence-derived attack graph connecting real entities."""
        stmt = select(SecurityEvent)
        if incident_id:
            stmt = stmt.where(SecurityEvent.incident_id == incident_id)
        elif case_id:
            stmt = stmt.where(SecurityEvent.case_id == case_id)
        events = list(self.db.scalars(stmt.order_by(SecurityEvent.timestamp.desc()).limit(limit)))

        nodes: dict[str, GraphNode] = {}
        rels: dict[str, GraphRelationship] = {}

        def add_node(node_id: str, label: str, node_type: str, props: dict[str, Any]) -> None:
            if node_id not in nodes:
                nodes[node_id] = GraphNode(id=node_id, label=label, type=node_type, properties=props)

        def add_rel(src: str, dst: str, rel_type: str, props: dict[str, Any]) -> None:
            rid = f"{src}:{rel_type}:{dst}"
            if rid not in rels:
                rels[rid] = GraphRelationship(id=rid, source=src, target=dst, type=rel_type, properties=props)

        for ev in events:
            ev_node_id = f"event:{ev.id}"
            add_node(
                ev_node_id,
                f"{ev.attack_category.value} ({ev.severity.value})",
                "SecurityEvent",
                {
                    "classification": ev.classification.value,
                    "risk_score": ev.risk_score,
                    "timestamp": ev.timestamp.isoformat(),
                },
            )
            src_node = None
            if ev.src_ip:
                src_node = f"ip:{ev.src_ip}"
                add_node(src_node, ev.src_ip, "IP", {"role": "source"})
                add_rel(src_node, ev_node_id, "TRIGGERED", {"event_id": str(ev.id)})
            if ev.dest_ip:
                dst_node = f"ip:{ev.dest_ip}"
                add_node(dst_node, ev.dest_ip, "IP", {"role": "destination"})
                add_rel(ev_node_id, dst_node, "TARGETED", {"port": ev.dest_port})
                if src_node and src_node != dst_node:
                    add_rel(src_node, dst_node, "CONNECTED_TO", {"protocol": ev.protocol, "port": ev.dest_port})
            if ev.hostname:
                host_node = f"host:{ev.hostname.lower()}"
                add_node(host_node, ev.hostname, "Host", {})
                add_rel(ev_node_id, host_node, "OBSERVED_ON", {})
            if ev.username:
                user_node = f"user:{ev.username.lower()}"
                add_node(user_node, ev.username, "User", {})
                add_rel(user_node, ev_node_id, "INVOLVED_IN", {})
                if ev.hostname:
                    add_rel(user_node, f"host:{ev.hostname.lower()}", "AUTHENTICATED_TO", {})
            if ev.process_name:
                proc_node = f"proc:{ev.process_name.lower()}"
                add_node(proc_node, ev.process_name, "Process", {})
                add_rel(ev_node_id, proc_node, "EXECUTED", {})
                if ev.hostname:
                    add_rel(f"host:{ev.hostname.lower()}", proc_node, "RAN_PROCESS", {})
            if ev.domain:
                dom_node = f"domain:{ev.domain.lower()}"
                add_node(dom_node, ev.domain, "Domain", {})
                add_rel(ev_node_id, dom_node, "COMMUNICATED_WITH", {})
            if ev.file_hash:
                file_node = f"file:{ev.file_hash.lower()}"
                add_node(file_node, ev.file_hash[:16] + "...", "File", {"hash": ev.file_hash})
                add_rel(ev_node_id, file_node, "REFERENCED_FILE", {})
            if ev.mitre_technique_id:
                mitre_node = f"mitre:{ev.mitre_technique_id}"
                add_node(mitre_node, ev.mitre_technique_id, "MITRE", {"tactic": ev.mitre_tactic})
                add_rel(ev_node_id, mitre_node, "MAPS_TO", {})
            if ev.incident_id:
                inc_node = f"incident:{ev.incident_id}"
                add_node(inc_node, f"Incident {str(ev.incident_id)[:8]}", "Incident", {})
                add_rel(ev_node_id, inc_node, "BELONGS_TO", {})

        return GraphResult(
            nodes=list(nodes.values()),
            relationships=list(rels.values()),
            total_nodes=len(nodes),
            total_relationships=len(rels),
        )


class ProbabilisticAttributionService:
    """Evidence-based probabilistic threat cluster attribution with explicit uncertainty."""

    def __init__(self, db: Session):
        self.db = db

    def assess(self, *, incident_id: UUID | None = None, case_id: UUID | None = None) -> ProbabilisticAttributionRead:
        if incident_id is None and case_id is None:
            raise DomainError("Scope required", "Provide incident_id or case_id for attribution.", 400)

        scope_type = "incident" if incident_id else "case"
        scope_id = incident_id or case_id
        assert scope_id is not None

        stmt = select(SecurityEvent)
        if incident_id:
            stmt = stmt.where(SecurityEvent.incident_id == incident_id)
        else:
            stmt = stmt.where(SecurityEvent.case_id == case_id)
        events = list(self.db.scalars(stmt))

        ttps = {ev.mitre_technique_id for ev in events if ev.mitre_technique_id}
        categories = {ev.attack_category.value for ev in events}
        indicators = {
            val.lower()
            for ev in events
            for val in (ev.src_ip, ev.dest_ip, ev.domain, ev.file_hash)
            if val
        }

        if case_id:
            iocs = list(self.db.scalars(select(IOC).where(IOC.case_id == case_id)))
            indicators.update(i.normalized_value.lower() for i in iocs)

        ti_records = []
        if indicators:
            ti_records = list(
                self.db.scalars(
                    select(ThreatIntelRecord).where(
                        ThreatIntelRecord.normalized_value.in_(list(indicators)[:50])
                    )
                )
            )
        malicious_ti = [r for r in ti_records if r.verdict.value in {"malicious", "suspicious"}]
        avg_ti_rel = (
            round(sum(r.source_reliability for r in ti_records) / len(ti_records))
            if ti_records
            else 50
        )

        candidates: list[ThreatClusterCandidate] = []
        for profile in THREAT_CLUSTER_PROFILES:
            ttp_overlap = sorted(ttps & profile["ttps"])
            cat_overlap = sorted(categories & profile["categories"])
            if not ttp_overlap and not cat_overlap:
                continue

            # Weighted evidence score — never approaches 1.0 without corroborated multi-source evidence
            ttp_score = len(ttp_overlap) / max(len(profile["ttps"]), 1)
            cat_score = len(cat_overlap) / max(len(profile["categories"]), 1)
            ti_bonus = min(0.15, len(malicious_ti) * 0.05)
            raw_prob = (ttp_score * 0.45) + (cat_score * 0.35) + ti_bonus
            # Cap at 0.82 if no external malicious TI corroboration, or 0.90 otherwise
            max_cap = 0.90 if len(malicious_ti) >= 2 else 0.78
            probability = round(min(max_cap, max(0.12, raw_prob)), 2)

            supporting = []
            if ttp_overlap:
                supporting.append(f"Matched MITRE ATT&CK techniques: {', '.join(ttp_overlap)}")
            if cat_overlap:
                supporting.append(f"Matched behavioral categories: {', '.join(cat_overlap)}")
            if malicious_ti:
                supporting.append(
                    f"{len(malicious_ti)} indicator(s) corroborated by threat intelligence feeds."
                )

            contradictory = []
            unmatched_cats = sorted(categories - profile["categories"] - {"other"})
            if unmatched_cats:
                contradictory.append(
                    f"Observed behaviors outside this cluster profile: {', '.join(unmatched_cats)}"
                )
            if len(indicators) <= 1:
                contradictory.append(
                    "Limited infrastructure diversity (<=1 distinct external indicator); single-IOC attribution is unreliable."
                )
            if not malicious_ti:
                contradictory.append(
                    "No external threat intelligence provider confirmed malicious infrastructure ownership."
                )

            conf_label = (
                "moderate"
                if probability >= 0.55 and len(supporting) >= 2
                else "low"
            )

            candidates.append(
                ThreatClusterCandidate(
                    cluster_id=profile["cluster_id"],
                    cluster_name=profile["cluster_name"],
                    probability=probability,
                    confidence_level=conf_label,
                    supporting_evidence=supporting,
                    contradictory_evidence=contradictory,
                    ttp_overlaps=ttp_overlap,
                    ioc_overlaps=[r.normalized_value for r in malicious_ti],
                    temporal_alignment=(
                        f"{len(events)} correlated event(s) within observed incident window."
                        if events
                        else "No timed security events linked to this scope."
                    ),
                    source_reliability=avg_ti_rel,
                )
            )

        candidates.sort(key=lambda c: c.probability, reverse=True)

        alternatives = [
            "Authorized administrative scripting, penetration testing, or vulnerability scanning.",
            "Opportunistic automated commodity tooling reusing shared cloud/VPS infrastructure.",
            "Benign misconfiguration or false-positive sensor signature match.",
        ]

        return ProbabilisticAttributionRead(
            scope_type=scope_type,
            scope_id=scope_id,
            methodology="probabilistic-evidence-fusion-v1",
            uncertainty_notice=(
                "Attribution estimates represent probabilistic threat-cluster hypotheses based on "
                "observable TTPs, behavioral overlap, and indicator intelligence. Single IPs or "
                "isolated IOCs never establish definitive threat-actor identity."
            ),
            candidates=candidates,
            alternative_explanations=alternatives,
            generated_at=datetime.now(UTC),
        )
