from collections import defaultdict
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import (
    CaseStatus,
    DetectionType,
    EvidenceRelationshipType,
    EvidenceStatus,
    InvestigationStatus,
    ObservationType,
    RiskLevel,
)
from cyberhunter.infrastructure.models import (
    Case,
    DetectionRun,
    Evidence,
    EvidenceRelationship,
    Investigation,
    Observation,
    User,
)
from cyberhunter.schemas.detection import CaseLinkRead, EvidenceCorrelationRead, RiskScoreRead
from cyberhunter.services.intelligence_service import IntelligenceService


class DetectionService:
    def __init__(self, db: Session):
        self.db = db

    def run_detection(
        self,
        *,
        actor: User,
        case_id: UUID | None = None,
        evidence_ids: list[UUID] | None = None,
    ) -> tuple[DetectionRun, list[Observation], Investigation | None]:
        evidence = self._load_evidence(case_id=case_id, evidence_ids=evidence_ids)
        if not evidence:
            raise DomainError(
                "No evidence",
                "Detection requires at least one evidence object.",
                400,
            )
        case = self._resolve_case(case_id, evidence, actor)
        if case.status == CaseStatus.closed:
            raise DomainError(
                "Case closed",
                "Reopen the case before creating new detection artifacts.",
                409,
            )
        existing_observation_ids = set(
            self.db.scalars(select(Observation.id).where(Observation.case_id == case.id))
        )
        observations = [
            *self._rule_based_observations(case, evidence, actor),
            *self._behavior_observations(case, evidence, actor),
        ]
        self._create_correlations(evidence, actor)
        risk = self.score_case(case.id)
        new_observations = [
            item for item in observations if item.id not in existing_observation_ids
        ]
        investigation = None
        if new_observations:
            investigation = self._build_investigation(
                case,
                new_observations,
                evidence,
                risk,
                actor,
            )
            IntelligenceService(self.db).map_observations_to_mitre(case.id)
        run = DetectionRun(
            case_id=case.id,
            detection_type=DetectionType.correlation,
            risk_level=risk.risk_level,
            risk_score=risk.risk_score,
            summary=self._summary(observations, evidence, risk),
            supporting_evidence_ids=[str(item.id) for item in evidence],
            generated_observation_ids=[str(item.id) for item in new_observations],
            generated_investigation_id=investigation.id if investigation else None,
            created_by_id=actor.id,
        )
        self.db.add(run)
        self.db.flush()
        return run, observations, investigation

    def score_case(self, case_id: UUID) -> RiskScoreRead:
        evidence = list(
            self.db.scalars(
                select(Evidence).where(
                    Evidence.case_id == case_id,
                    Evidence.status == EvidenceStatus.active,
                )
            )
        )
        active_evidence_ids = {item.id for item in evidence}
        observations = [
            item
            for item in self.db.scalars(
                select(Observation).where(Observation.case_id == case_id)
            )
            if item.evidence_id is None or item.evidence_id in active_evidence_ids
        ]
        signals: dict[str, tuple[int, str, list[UUID]]] = {}

        for item in evidence:
            text = self._evidence_text(item)
            observables = self._observables(item)
            command_line = observables.get("command_line", "").lower()
            if "ransomware" in text or "shadow copies" in text:
                self._add_signal(
                    signals,
                    "ransomware",
                    40,
                    "Ransomware behavior or impact language was observed.",
                    item.id,
                )
            if any(token in text for token in ("mimikatz", "credential dumping", "lsass dump")):
                self._add_signal(
                    signals,
                    "credential_access",
                    35,
                    "Credential-access tooling or dumping behavior was observed.",
                    item.id,
                )
            if (
                ("powershell" in text and any(token in text for token in (" -enc", "encoded")))
                or " -enc" in command_line
                or "frombase64string" in command_line
            ):
                self._add_signal(
                    signals,
                    "encoded_execution",
                    30,
                    "Encoded or Base64-decoded command execution was observed.",
                    item.id,
                )
            event_type = str(item.evidence_metadata.get("event_type", "")).lower()
            alert_text = " ".join(
                [
                    str(item.evidence_metadata.get("signature", "")),
                    str(item.evidence_metadata.get("category", "")),
                    item.summary,
                ]
            ).lower()
            if event_type == "alert" and any(
                token in alert_text
                for token in ("malware", "command and control", "c2", "trojan", "exploit")
            ):
                self._add_signal(
                    signals,
                    "network_alert",
                    30,
                    "A security sensor reported a high-signal malicious network alert.",
                    item.id,
                )
            if any(
                token in text
                for token in ("port_opened", "new listening port", "baseline_violation", "unexpected service")
            ):
                self._add_signal(
                    signals,
                    "unexpected_listening_port",
                    25,
                    "Host port intelligence detected an unexpected listening service or baseline anomaly.",
                    item.id,
                )


        failure_evidence = [
            item.id
            for item in evidence
            if any(token in self._evidence_text(item) for token in ("login failed", "logon failed"))
        ]
        if len(failure_evidence) >= 5:
            signals["authentication_failures"] = (
                25,
                "Five or more authentication failures were observed.",
                failure_evidence,
            )

        score = sum(weight for weight, _, _ in signals.values())
        signal_evidence = {evidence_id for _, _, ids in signals.values() for evidence_id in ids}
        if len(signal_evidence) >= 2 and len(signals) >= 2:
            score += 10
            signals["corroboration"] = (
                10,
                "Independent evidence objects corroborate multiple suspicious behaviors.",
                list(signal_evidence),
            )
        analyst_observations = [
            item
            for item in observations
            if item.source not in {"rule", "behavior"}
        ]
        if analyst_observations:
            score += 5
            signals["analyst_context"] = (
                5,
                "Analyst-authored observations add supporting investigative context.",
                [item.evidence_id for item in analyst_observations if item.evidence_id],
            )
        score = min(score, 100)
        factors = [description for _, description, _ in signals.values()]
        supporting = [evidence_id for _, _, ids in signals.values() for evidence_id in ids]
        return RiskScoreRead(
            case_id=case_id,
            risk_score=score,
            risk_level=self._risk_level(score),
            factors=factors or ["No high-risk detection factors were identified."],
            supporting_evidence_ids=list(dict.fromkeys(supporting)),
        )

    def build_timeline(self, case_id: UUID) -> list[dict]:
        evidence = list(
            self.db.scalars(
                select(Evidence).where(
                    Evidence.case_id == case_id,
                    Evidence.status == EvidenceStatus.active,
                )
            )
        )
        active_evidence_ids = {item.id for item in evidence}
        observations = [
            item
            for item in self.db.scalars(
                select(Observation).where(Observation.case_id == case_id)
            )
            if item.evidence_id is None or item.evidence_id in active_evidence_ids
        ]
        investigations = list(
            self.db.scalars(select(Investigation).where(Investigation.case_id == case_id))
        )
        events: list[dict] = []
        for evidence_item in evidence:
            events.append(
                {
                    "event_type": "evidence",
                    "occurred_at": evidence_item.observed_at or evidence_item.created_at,
                    "title": evidence_item.summary,
                    "detail": evidence_item.source,
                    "evidence_ids": [evidence_item.id],
                    "metadata": evidence_item.evidence_metadata,
                }
            )
        for observation_item in observations:
            events.append(
                {
                    "event_type": "observation",
                    "occurred_at": observation_item.observed_at or observation_item.created_at,
                    "title": observation_item.value,
                    "detail": observation_item.source,
                    "evidence_ids": [
                        observation_item.evidence_id
                    ] if observation_item.evidence_id else [],
                    "metadata": observation_item.observation_metadata,
                }
            )
        for investigation_item in investigations:
            raw_supporting_ids = investigation_item.findings.get(
                "supporting_evidence_ids",
                [],
            )
            supporting_ids: list[UUID] = []
            if isinstance(raw_supporting_ids, list):
                for value in raw_supporting_ids:
                    try:
                        evidence_id = UUID(str(value))
                    except (TypeError, ValueError):
                        continue
                    if evidence_id in active_evidence_ids:
                        supporting_ids.append(evidence_id)
            events.append(
                {
                    "event_type": "investigation",
                    "occurred_at": investigation_item.created_at,
                    "title": investigation_item.title,
                    "detail": investigation_item.hypothesis,
                    "evidence_ids": list(dict.fromkeys(supporting_ids)),
                    "metadata": investigation_item.findings,
                }
            )
        return sorted(events, key=lambda item: item["occurred_at"], reverse=True)

    def list_observations(self, case_id: UUID | None = None) -> list[Observation]:
        stmt = select(Observation).order_by(Observation.created_at.desc())
        if case_id is not None:
            stmt = stmt.where(Observation.case_id == case_id)
        return list(self.db.scalars(stmt))

    def correlate_evidence(self, case_id: UUID) -> list[EvidenceCorrelationRead]:
        evidence = list(
            self.db.scalars(
                select(Evidence).where(
                    Evidence.case_id == case_id,
                    Evidence.status == EvidenceStatus.active,
                )
            )
        )
        groups: dict[tuple[str, str], list[UUID]] = defaultdict(list)
        for item in evidence:
            for key, value in self._observables(item).items():
                if value:
                    groups[(key, value)].append(item.id)
        return [
            EvidenceCorrelationRead(
                observable=key,
                value=value,
                evidence_ids=ids,
                explanation=f"{len(ids)} evidence objects share {key}={value}.",
            )
            for (key, value), ids in groups.items()
            if len(ids) > 1
        ]

    def link_cases(self, case_id: UUID) -> list[CaseLinkRead]:
        base_evidence = list(self.db.scalars(select(Evidence).where(Evidence.case_id == case_id)))
        base_observables = self._case_observables(base_evidence)
        other_evidence = list(self.db.scalars(select(Evidence).where(Evidence.case_id != case_id)))
        grouped: dict[UUID, list[Evidence]] = defaultdict(list)
        for item in other_evidence:
            grouped[item.case_id].append(item)
        links: list[CaseLinkRead] = []
        for linked_case_id, evidence in grouped.items():
            shared = {
                key: value
                for key, value in self._case_observables(evidence).items()
                if base_observables.get(key) == value
            }
            if shared:
                links.append(
                    CaseLinkRead(
                        case_id=case_id,
                        linked_case_id=linked_case_id,
                        shared_observables=shared,
                        supporting_evidence_ids=[item.id for item in evidence],
                        explanation="Cases are linked by shared normalized observables.",
                    )
                )
        return links

    def _load_evidence(
        self,
        *,
        case_id: UUID | None,
        evidence_ids: list[UUID] | None,
    ) -> list[Evidence]:
        stmt = select(Evidence).where(Evidence.status == EvidenceStatus.active)
        if evidence_ids:
            unique_ids = list(dict.fromkeys(evidence_ids))
            stmt = stmt.where(Evidence.id.in_(unique_ids))
        elif case_id:
            stmt = stmt.where(Evidence.case_id == case_id)
        else:
            raise DomainError(
                "Scope required",
                "Provide case_id or evidence_ids for detection.",
                400,
            )
        evidence = list(self.db.scalars(stmt))
        if evidence_ids and len(evidence) != len(set(evidence_ids)):
            raise DomainError(
                "Invalid evidence scope",
                "One or more evidence objects are missing, superseded, or retracted.",
                400,
            )
        if case_id is not None and any(item.case_id != case_id for item in evidence):
            raise DomainError(
                "Invalid evidence scope",
                "Every evidence object must belong to the requested case.",
                400,
            )
        return evidence

    def _resolve_case(self, case_id: UUID | None, evidence: list[Evidence], actor: User) -> Case:
        if case_id is not None:
            case = self.db.get(Case, case_id)
            if case is None:
                raise DomainError("Case not found", "The target case does not exist.", 404)
            return case
        evidence_case_ids = {item.case_id for item in evidence}
        if len(evidence_case_ids) == 1:
            case = self.db.get(Case, next(iter(evidence_case_ids)))
            if case is None:
                raise DomainError("Case not found", "The evidence case does not exist.", 404)
            return case
        raise DomainError(
            "Invalid evidence scope",
            "Cross-case evidence cannot be moved or mutated by a detection run.",
            400,
        )

    def _rule_based_observations(
        self,
        case: Case,
        evidence: list[Evidence],
        actor: User,
    ) -> list[Observation]:
        observations: list[Observation] = []
        for item in evidence:
            text = self._evidence_text(item)
            observables = self._observables(item)
            command_line = observables.get("command_line", "").lower()
            matches: list[tuple[str, str]] = []
            if (
                ("powershell" in text and any(token in text for token in (" -enc", "encoded")))
                or " -enc" in command_line
                or "frombase64string" in command_line
            ):
                matches.append(("CH-EXEC-001", "Encoded command execution was observed."))
            if any(token in text for token in ("mimikatz", "credential dumping", "lsass dump")):
                matches.append(("CH-CRED-001", "Credential-access behavior was observed."))
            if "ransomware" in text or "shadow copies" in text:
                matches.append(("CH-IMPACT-001", "Ransomware-related behavior was observed."))
            event_type = str(item.evidence_metadata.get("event_type", "")).lower()
            if event_type == "alert" and any(
                token in text
                for token in ("malware", "command and control", " c2", "trojan", "exploit")
            ):
                matches.append(
                    ("CH-NET-001", "A high-signal malicious network alert was observed.")
                )
            for rule_id, message in matches:
                observations.append(
                    self._observation(case, item, message, "rule", actor, rule_id=rule_id)
                )
        return observations

    def _behavior_observations(
        self,
        case: Case,
        evidence: list[Evidence],
        actor: User,
    ) -> list[Observation]:
        observations: list[Observation] = []
        for item in evidence:
            observables = self._observables(item)
            command_line = observables.get("command_line", "").lower()
            if any(token in command_line for token in ("invoke-webrequest", "downloadstring")):
                message = "Command-line behavior indicates remote payload retrieval."
                observations.append(
                    self._observation(
                        case,
                        item,
                        message,
                        "behavior",
                        actor,
                        rule_id="CH-EXEC-002",
                    )
                )
        return observations

    def _create_correlations(self, evidence: list[Evidence], actor: User) -> None:
        by_observable: dict[tuple[str, str], list[Evidence]] = defaultdict(list)
        for item in evidence:
            for key, value in self._observables(item).items():
                if value:
                    by_observable[(key, value)].append(item)
        for (key, value), items in by_observable.items():
            if len(items) < 2:
                continue
            source = items[0]
            for target in items[1:]:
                existing = self.db.scalar(
                    select(EvidenceRelationship).where(
                        EvidenceRelationship.source_evidence_id == source.id,
                        EvidenceRelationship.target_evidence_id == target.id,
                        EvidenceRelationship.relationship_type
                        == EvidenceRelationshipType.references,
                    )
                )
                if existing is not None:
                    continue
                relationship = EvidenceRelationship(
                    source_evidence_id=source.id,
                    target_evidence_id=target.id,
                    relationship_type=EvidenceRelationshipType.references,
                    rationale=f"Both evidence objects share {key}={value}.",
                    created_by_id=actor.id,
                )
                self.db.add(relationship)

    def _build_investigation(
        self,
        case: Case,
        observations: list[Observation],
        evidence: list[Evidence],
        risk: RiskScoreRead,
        actor: User,
    ) -> Investigation:
        summary = self._summary(observations, evidence, risk)
        investigation = Investigation(
            case_id=case.id,
            title=f"Investigation: {risk.risk_level.value} risk telemetry behavior",
            hypothesis=summary,
            status=InvestigationStatus.active,
            lead_id=actor.id,
            findings={
                "summary": summary,
                "risk_score": risk.risk_score,
                "risk_level": risk.risk_level.value,
                "supporting_evidence_ids": [str(item.id) for item in evidence],
                "observation_ids": [str(item.id) for item in observations],
            },
        )
        self.db.add(investigation)
        self.db.flush()
        return investigation

    def _observation(
        self,
        case: Case,
        evidence: Evidence,
        value: str,
        source: str,
        actor: User,
        rule_id: str,
    ) -> Observation:
        existing = self.db.scalar(
            select(Observation).where(
                Observation.case_id == case.id,
                Observation.evidence_id == evidence.id,
                Observation.source == source,
                Observation.value == value,
            )
        )
        if existing is not None:
            return existing
        observation = Observation(
            case_id=case.id,
            evidence_id=evidence.id,
            observation_type=ObservationType.behavior,
            value=value,
            source=source,
            observed_at=evidence.observed_at or datetime.now(UTC),
            observation_metadata={
                "supporting_evidence_id": str(evidence.id),
                "rule_id": rule_id,
                "detection_confidence": evidence.confidence,
                "explanation": f"Derived directly from evidence {evidence.id}.",
            },
            created_by_id=actor.id,
        )
        self.db.add(observation)
        self.db.flush()
        return observation

    def _add_signal(
        self,
        signals: dict[str, tuple[int, str, list[UUID]]],
        key: str,
        weight: int,
        description: str,
        evidence_id: UUID,
    ) -> None:
        if key not in signals:
            signals[key] = (weight, description, [evidence_id])
            return
        existing_weight, existing_description, evidence_ids = signals[key]
        if evidence_id not in evidence_ids:
            evidence_ids.append(evidence_id)
        signals[key] = (existing_weight, existing_description, evidence_ids)

    def _summary(
        self,
        observations: list[Observation],
        evidence: list[Evidence],
        risk: RiskScoreRead,
    ) -> str:
        evidence_refs = ", ".join(str(item.id) for item in evidence[:5])
        return (
            f"{len(observations)} observations were generated from {len(evidence)} "
            f"supporting evidence objects. Risk is {risk.risk_level.value} "
            f"({risk.risk_score}/100). Supporting evidence: {evidence_refs}."
        )

    def _risk_level(self, score: int) -> RiskLevel:
        if score >= 80:
            return RiskLevel.critical
        if score >= 60:
            return RiskLevel.high
        if score >= 30:
            return RiskLevel.medium
        return RiskLevel.low

    def _evidence_text(self, evidence: Evidence) -> str:
        return " ".join(
            [
                evidence.summary,
                evidence.source,
                " ".join(evidence.tags),
                str(evidence.content),
                str(evidence.evidence_metadata),
            ]
        ).lower()

    def _observables(self, evidence: Evidence) -> dict[str, str]:
        observables = evidence.evidence_metadata.get("observables", {})
        if isinstance(observables, dict):
            return {str(key): str(value) for key, value in observables.items() if value}
        return {}

    def _case_observables(self, evidence: list[Evidence]) -> dict[str, str]:
        merged: dict[str, str] = {}
        for item in evidence:
            merged.update(self._observables(item))
        return merged
