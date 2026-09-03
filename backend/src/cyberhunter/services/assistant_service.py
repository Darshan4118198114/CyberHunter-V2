from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.core.errors import DomainError
from cyberhunter.infrastructure.models import Case, Evidence, Investigation, Observation
from cyberhunter.schemas.assistant import (
    AttackDnaMatch,
    DefensiveRecommendation,
    EvidenceCitation,
    InvestigationPathSuggestion,
    InvestigationSummary,
    NextStepPrediction,
    SuspiciousActivityExplanation,
)
from cyberhunter.services.detection_service import DetectionService


class AssistantService:
    def __init__(self, db: Session):
        self.db = db
        self.detection = DetectionService(db)

    def summarize_investigation(
        self,
        case_id: UUID,
        investigation_id: UUID | None = None,
    ) -> InvestigationSummary:
        case = self._case(case_id)
        investigation = self._investigation(case_id, investigation_id)
        evidence = self._case_evidence(case_id)
        observations = self._case_observations(case_id)
        risk = self.detection.score_case(case_id)
        title = investigation.title if investigation else case.title
        observation_text = [item.value for item in observations[:8]]
        summary = (
            f"{case.title} contains {len(evidence)} evidence objects and "
            f"{len(observations)} observations. Current risk is "
            f"{risk.risk_level.value} ({risk.risk_score}/100). "
            "The assessment is limited to stored evidence and analyst observations."
        )
        if investigation:
            summary = f"{summary} Investigation hypothesis: {investigation.hypothesis}"
        return InvestigationSummary(
            case_id=case_id,
            investigation_id=investigation.id if investigation else None,
            title=title,
            executive_summary=summary,
            risk_level=risk.risk_level.value,
            risk_score=risk.risk_score,
            key_observations=observation_text,
            supporting_evidence=self._citations(evidence[:10]),
            generated_at=datetime.now(UTC),
        )

    def explain_suspicious_activity(self, case_id: UUID) -> SuspiciousActivityExplanation:
        evidence = self._case_evidence(case_id)
        observations = self._case_observations(case_id)
        if not evidence and not observations:
            raise DomainError(
                "No investigative material",
                "The case does not yet contain evidence or observations to explain.",
                400,
            )
        suspicious = [item for item in evidence if self._is_suspicious(item)]
        cited = suspicious or evidence[:5]
        steps = [
            "The assistant reviewed only persisted evidence, observations, and case context.",
            f"{len(observations)} observations were considered as analyst-visible findings.",
            f"{len(suspicious)} evidence objects matched suspicious behavior indicators.",
            "No offensive action or external system interaction was performed.",
        ]
        explanation = (
            "Suspicious activity is indicated by high-signal telemetry such as encoded "
            "execution, credential access language, malware references, network detections, "
            "or repeated failure patterns. Each conclusion remains tied to evidence records."
        )
        return SuspiciousActivityExplanation(
            case_id=case_id,
            explanation=explanation,
            reasoning_steps=steps,
            supporting_evidence=self._citations(cited[:10]),
        )

    def suggest_paths(self, case_id: UUID) -> list[InvestigationPathSuggestion]:
        evidence = self._case_evidence(case_id)
        correlations = self.detection.correlate_evidence(case_id)
        paths: list[InvestigationPathSuggestion] = []
        if correlations:
            ids = correlations[0].evidence_ids
            paths.append(
                InvestigationPathSuggestion(
                    title="Validate correlated observables",
                    rationale=correlations[0].explanation,
                    supporting_evidence_ids=ids,
                    analyst_actions=[
                        "Review all evidence sharing the observable.",
                        "Confirm whether the observable appears in trusted baselines.",
                        "Document whether the relationship supports a campaign hypothesis.",
                    ],
                )
            )
        suspicious = [item for item in evidence if self._is_suspicious(item)]
        if suspicious:
            paths.append(
                InvestigationPathSuggestion(
                    title="Trace suspicious execution and identity impact",
                    rationale="Suspicious execution or credential indicators were observed.",
                    supporting_evidence_ids=[item.id for item in suspicious[:8]],
                    analyst_actions=[
                        "Confirm affected host and user from source telemetry.",
                        "Check adjacent timeline events before and after execution.",
                        "Preserve related evidence before containment decisions.",
                    ],
                )
            )
        paths.append(
            InvestigationPathSuggestion(
                title="Complete evidence coverage review",
                rationale="Enterprise investigations should verify host, network, identity, "
                "and file evidence before closure.",
                supporting_evidence_ids=[item.id for item in evidence[:5]],
                analyst_actions=[
                    "Identify missing telemetry sources for this case.",
                    "Run IOC extraction and MITRE mapping if not already completed.",
                    "Generate a report for peer review before closing the case.",
                ],
            )
        )
        return paths

    def predict_next_step(self, case_id: UUID) -> NextStepPrediction:
        evidence = self._case_evidence(case_id)
        text = " ".join(self._evidence_text(item) for item in evidence)
        if any(token in text for token in ("credential", "mimikatz", "logon", "account")):
            step = "Lateral movement using compromised credentials"
            reasoning = (
                "A deterministic heuristic linked credential-related evidence to a common "
                "follow-on behavior; this is not a probabilistic forecast."
            )
            confidence = 55
        elif any(token in text for token in ("powershell", "encoded", "script")):
            step = "Persistence or follow-on payload execution"
            reasoning = (
                "A deterministic heuristic linked scripted execution to common follow-on "
                "behaviors; analyst validation is required."
            )
            confidence = 50
        elif any(token in text for token in ("suricata", "zeek", "beacon", "domain")):
            step = "Command-and-control communications or data staging"
            reasoning = (
                "A deterministic heuristic found network indicators that can accompany "
                "external coordination; benign explanations remain possible."
            )
            confidence = 45
        else:
            step = "Additional reconnaissance within the affected environment"
            reasoning = "Observed evidence is insufficient for a stronger pattern prediction."
            confidence = 45
        return NextStepPrediction(
            predicted_step=step,
            confidence=confidence,
            reasoning=reasoning,
            supporting_evidence=self._citations(evidence[:8]),
        )

    def recommend_defensive_actions(self, case_id: UUID) -> list[DefensiveRecommendation]:
        recommendations: list[DefensiveRecommendation] = []
        evidence = self._case_evidence(case_id)
        seen: set[tuple[str, str]] = set()
        for item in evidence:
            observables = self._observables(item)
            suspicious = self._is_suspicious(item)
            credential_signal = any(
                token in self._evidence_text(item)
                for token in ("mimikatz", "credential dumping", "lsass dump")
            )
            network_alert = str(item.evidence_metadata.get("event_type", "")).lower() == "alert"
            action_targets: list[tuple[str, str]] = []
            if suspicious:
                action_targets.extend(
                    [("host", "isolate_endpoint"), ("hostname", "isolate_endpoint")]
                )
            if suspicious and network_alert:
                action_targets.extend(
                    [("dest_ip", "block_ip_or_domain"), ("domain", "block_ip_or_domain")]
                )
            if credential_signal:
                action_targets.extend(
                    [("user", "disable_account"), ("account", "disable_account")]
                )
            if suspicious:
                action_targets.extend(
                    [("file_hash", "quarantine_file"), ("file_path", "quarantine_file")]
                )
            for key, action in action_targets:
                target = observables.get(key)
                if not target or (action, target) in seen:
                    continue
                seen.add((action, target))
                recommendations.append(
                    DefensiveRecommendation(
                        action=action,  # type: ignore[arg-type]
                        target=target,
                        priority=self._priority(item),
                        reasoning=(
                            f"{key}={target} appears in evidence {item.id}. "
                            "The action is defensive containment and requires analyst approval."
                        ),
                        supporting_evidence=self._citations([item]),
                    )
                )
        return recommendations

    def attack_dna(self, case_id: UUID) -> list[AttackDnaMatch]:
        current = self._case(case_id)
        current_evidence = self._case_evidence(case_id)
        current_observables = self._case_observable_sets(current_evidence)
        generic_tags = {"telemetry", "event", "sysmon", "suricata", "zeek", "windows"}
        current_tags = {
            tag for item in current_evidence for tag in item.tags if tag not in generic_tags
        }
        cases = self.db.scalars(select(Case).where(Case.id != current.id)).all()
        matches: list[AttackDnaMatch] = []
        for historical in cases:
            historical_evidence = self._case_evidence(historical.id)
            historical_observables = self._case_observable_sets(historical_evidence)
            historical_tags = {
                tag for item in historical_evidence for tag in item.tags if tag not in generic_tags
            }
            shared_observables = {}
            for key, values in current_observables.items():
                shared_values = values & historical_observables.get(key, set())
                if shared_values:
                    shared_observables[key] = sorted(shared_values)[0]
            shared_tags = sorted(current_tags & historical_tags)
            observable_union = sum(
                len(values | historical_observables.get(key, set()))
                for key, values in current_observables.items()
            )
            observable_similarity = (
                len(shared_observables) / max(observable_union, 1)
            )
            tag_union = len(current_tags | historical_tags)
            tag_similarity = len(shared_tags) / max(tag_union, 1)
            score = round((observable_similarity * 75) + (tag_similarity * 25))
            if score < 20:
                continue
            matches.append(
                AttackDnaMatch(
                    historical_case_id=historical.id,
                    historical_case_title=historical.title,
                    similarity_score=score,
                    shared_observables=shared_observables,
                    shared_tags=shared_tags,
                    supporting_evidence_ids=[item.id for item in historical_evidence[:10]],
                    explanation=(
                        "Cases share normalized observables or tags. This suggests possible "
                        "campaign similarity and requires analyst validation."
                    ),
                )
            )
        return sorted(matches, key=lambda item: item.similarity_score, reverse=True)

    def _case(self, case_id: UUID) -> Case:
        case = self.db.get(Case, case_id)
        if case is None:
            raise DomainError("Case not found", "The requested case does not exist.", 404)
        return case

    def _investigation(
        self,
        case_id: UUID,
        investigation_id: UUID | None,
    ) -> Investigation | None:
        if investigation_id:
            investigation = self.db.get(Investigation, investigation_id)
            if investigation is None or investigation.case_id != case_id:
                raise DomainError(
                    "Investigation not found",
                    "The requested investigation does not exist for this case.",
                    404,
                )
            return investigation
        return self.db.scalars(
            select(Investigation)
            .where(Investigation.case_id == case_id)
            .order_by(Investigation.updated_at.desc())
        ).first()

    def _case_evidence(self, case_id: UUID) -> list[Evidence]:
        return list(self.db.scalars(select(Evidence).where(Evidence.case_id == case_id)))

    def _case_observations(self, case_id: UUID) -> list[Observation]:
        return list(self.db.scalars(select(Observation).where(Observation.case_id == case_id)))

    def _citations(self, evidence: list[Evidence]) -> list[EvidenceCitation]:
        return [
            EvidenceCitation(
                evidence_id=item.id,
                summary=item.summary,
                source=item.source,
                confidence=item.confidence,
            )
            for item in evidence
        ]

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

    def _case_observable_sets(self, evidence: list[Evidence]) -> dict[str, set[str]]:
        merged: dict[str, set[str]] = {}
        for item in evidence:
            for key, value in self._observables(item).items():
                merged.setdefault(key, set()).add(value)
        return merged

    def _is_suspicious(self, evidence: Evidence) -> bool:
        text = self._evidence_text(evidence)
        tokens = ("malware", "ransomware", "credential", "mimikatz", "powershell", "encoded")
        return any(token in text for token in tokens) or "suricata" in evidence.tags

    def _priority(self, evidence: Evidence) -> str:
        text = self._evidence_text(evidence)
        if any(token in text for token in ("ransomware", "mimikatz", "credential dumping")):
            return "high"
        if self._is_suspicious(evidence):
            return "medium"
        return "low"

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
