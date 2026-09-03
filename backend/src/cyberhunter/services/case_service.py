import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import String, cast, or_, select
from sqlalchemy.orm import Session, selectinload

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import CaseStatus, EvidenceStatus
from cyberhunter.infrastructure.models import (
    Case,
    Evidence,
    EvidenceRelationship,
    Investigation,
    Observation,
    User,
)
from cyberhunter.schemas.cases import (
    CaseCreate,
    CaseUpdate,
    EvidenceCreate,
    EvidenceRelationshipCreate,
    EvidenceVersionCreate,
    InvestigationCreate,
    InvestigationUpdate,
    ObservationCreate,
)


class CaseService:
    def __init__(self, db: Session):
        self.db = db

    def list_cases(self, *, limit: int = 50, offset: int = 0) -> list[Case]:
        stmt = select(Case).order_by(Case.updated_at.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt))

    def get_case(self, case_id: UUID) -> Case:
        stmt = (
            select(Case)
            .options(selectinload(Case.evidence), selectinload(Case.investigations))
            .where(Case.id == case_id)
        )
        case = self.db.scalar(stmt)
        if case is None:
            raise DomainError(
                "Case not found",
                "The requested investigation case does not exist.",
                404,
            )
        return case

    def assign_case(self, case_id: UUID, assigned_to_id: UUID) -> Case:
        case = self.get_case(case_id)
        self._require_open_case(case)
        assignee = self.db.get(User, assigned_to_id)
        if assignee is None or not assignee.is_active:
            raise DomainError(
                "Assignee not found",
                "The assigned user does not exist or is inactive.",
                404,
            )
        case.assigned_to_id = assignee.id
        self.db.flush()
        return case

    def close_case(self, case_id: UUID, actor: User) -> Case:
        case = self.get_case(case_id)
        self._require_open_case(case)
        case.status = CaseStatus.closed
        case.closed_at = datetime.now(UTC)
        case.closed_by_id = actor.id
        self.db.flush()
        return case

    def create_case(self, payload: CaseCreate, actor: User) -> Case:
        case = Case(
            title=payload.title,
            description=payload.description,
            severity=payload.severity,
            status=CaseStatus.open,
            created_by_id=actor.id,
        )
        self.db.add(case)
        self.db.flush()
        return case

    def update_case(self, case_id: UUID, payload: CaseUpdate) -> Case:
        case = self.get_case(case_id)
        self._require_open_case(case)
        update_data = payload.model_dump(exclude_unset=True)
        if update_data.get("status") == CaseStatus.closed:
            raise DomainError(
                "Invalid case transition",
                "Use the close-case action so closure evidence is recorded.",
                409,
            )
        for field, value in update_data.items():
            setattr(case, field, value)
        self.db.flush()
        return case

    def add_evidence(self, case_id: UUID, payload: EvidenceCreate, actor: User) -> Evidence:
        case = self.get_case(case_id)
        self._require_open_case(case)
        metadata = {
            **payload.metadata,
            "content_sha256": self._content_fingerprint(payload.content),
        }
        evidence = Evidence(
            case_id=case.id,
            kind=payload.kind,
            status=EvidenceStatus.active,
            source=payload.source,
            summary=payload.summary,
            content=payload.content,
            evidence_metadata=metadata,
            tags=sorted(set(payload.tags)),
            confidence=payload.confidence,
            version=1,
            observed_at=payload.observed_at,
            created_by_id=actor.id,
        )
        self.db.add(evidence)
        self.db.flush()
        return evidence

    def get_evidence(self, evidence_id: UUID) -> Evidence:
        stmt = (
            select(Evidence)
            .options(
                selectinload(Evidence.outgoing_relationships),
                selectinload(Evidence.incoming_relationships),
                selectinload(Evidence.observations),
            )
            .where(Evidence.id == evidence_id)
        )
        evidence = self.db.scalar(stmt)
        if evidence is None:
            raise DomainError("Evidence not found", "The requested evidence does not exist.", 404)
        return evidence

    def search_evidence(
        self,
        *,
        case_id: UUID | None = None,
        query: str | None = None,
        kind: str | None = None,
        status: str | None = None,
        tag: str | None = None,
        min_confidence: int | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Evidence]:
        stmt = select(Evidence)
        if case_id is not None:
            stmt = stmt.where(Evidence.case_id == case_id)
        if query:
            like = f"%{query}%"
            stmt = stmt.where(
                or_(
                    Evidence.summary.ilike(like),
                    Evidence.source.ilike(like),
                    cast(Evidence.tags, String).ilike(like),
                    cast(Evidence.content, String).ilike(like),
                    cast(Evidence.evidence_metadata, String).ilike(like),
                )
            )
        if kind:
            stmt = stmt.where(Evidence.kind == kind)
        if status:
            stmt = stmt.where(Evidence.status == status)
        if tag:
            stmt = stmt.where(Evidence.tags.contains([tag]))
        if min_confidence is not None:
            stmt = stmt.where(Evidence.confidence >= min_confidence)
        stmt = stmt.order_by(Evidence.created_at.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt))

    def create_evidence_version(
        self,
        evidence_id: UUID,
        payload: EvidenceVersionCreate,
        actor: User,
    ) -> Evidence:
        current = self.get_evidence(evidence_id)
        case = self.get_case(current.case_id)
        self._require_open_case(case)
        if current.status != EvidenceStatus.active:
            raise DomainError(
                "Invalid evidence version",
                "Only the active evidence version can be superseded.",
                409,
            )
        current.status = EvidenceStatus.superseded
        version = Evidence(
            case_id=current.case_id,
            kind=payload.kind,
            status=EvidenceStatus.active,
            source=payload.source,
            summary=payload.summary,
            content=payload.content,
            evidence_metadata={
                **payload.metadata,
                "change_summary": payload.change_summary,
                "content_sha256": self._content_fingerprint(payload.content),
            },
            tags=sorted(set(payload.tags)),
            confidence=payload.confidence,
            version=current.version + 1,
            version_group_id=current.version_group_id,
            previous_version_id=current.id,
            observed_at=payload.observed_at,
            created_by_id=actor.id,
        )
        self.db.add(version)
        self.db.flush()
        return version

    def create_relationship(
        self,
        evidence_id: UUID,
        payload: EvidenceRelationshipCreate,
        actor: User,
    ) -> EvidenceRelationship:
        source = self.get_evidence(evidence_id)
        target = self.get_evidence(payload.target_evidence_id)
        self._require_open_case(self.get_case(source.case_id))
        if source.id == target.id:
            raise DomainError(
                "Invalid relationship",
                "Evidence cannot be related to itself.",
            )
        if source.case_id != target.case_id:
            raise DomainError(
                "Invalid relationship",
                "Evidence relationships must stay within the same case.",
            )
        existing = self.db.scalar(
            select(EvidenceRelationship).where(
                EvidenceRelationship.source_evidence_id == source.id,
                EvidenceRelationship.target_evidence_id == target.id,
                EvidenceRelationship.relationship_type == payload.relationship_type,
            )
        )
        if existing is not None:
            raise DomainError(
                "Duplicate relationship",
                "This evidence relationship already exists.",
                409,
            )
        relationship = EvidenceRelationship(
            source_evidence_id=source.id,
            target_evidence_id=target.id,
            relationship_type=payload.relationship_type,
            rationale=payload.rationale,
            created_by_id=actor.id,
        )
        self.db.add(relationship)
        self.db.flush()
        return relationship

    def list_evidence_timeline(self, case_id: UUID) -> list[Evidence | Observation]:
        self.get_case(case_id)
        evidence = list(
            self.db.scalars(
                select(Evidence)
                .where(Evidence.case_id == case_id)
                .order_by(Evidence.created_at.desc())
            )
        )
        observations = list(
            self.db.scalars(
                select(Observation)
                .where(Observation.case_id == case_id)
                .order_by(Observation.created_at.desc())
            )
        )
        return sorted(
            [*evidence, *observations],
            key=lambda item: item.created_at,
            reverse=True,
        )

    def add_observation(
        self,
        case_id: UUID,
        payload: ObservationCreate,
        actor: User,
    ) -> Observation:
        case = self.get_case(case_id)
        self._require_open_case(case)
        if payload.evidence_id is not None:
            evidence = self.get_evidence(payload.evidence_id)
            if evidence.case_id != case.id:
                raise DomainError(
                    "Invalid observation",
                    "Observation evidence must belong to the same case.",
                )
        observation = Observation(
            case_id=case.id,
            evidence_id=payload.evidence_id,
            observation_type=payload.observation_type,
            value=payload.value,
            source=payload.source,
            observed_at=payload.observed_at,
            observation_metadata=payload.metadata,
            created_by_id=actor.id,
        )
        self.db.add(observation)
        self.db.flush()
        return observation

    def create_investigation(
        self,
        case_id: UUID,
        payload: InvestigationCreate,
    ) -> Investigation:
        case = self.get_case(case_id)
        self._require_open_case(case)
        if payload.lead_id is not None:
            lead = self.db.get(User, payload.lead_id)
            if lead is None or not lead.is_active:
                raise DomainError(
                    "Lead not found",
                    "The investigation lead does not exist or is inactive.",
                    404,
                )
        investigation = Investigation(
            case_id=case.id,
            title=payload.title,
            hypothesis=payload.hypothesis,
            lead_id=payload.lead_id,
            findings=payload.findings,
        )
        self.db.add(investigation)
        self.db.flush()
        return investigation

    def update_investigation(
        self,
        investigation_id: UUID,
        payload: InvestigationUpdate,
    ) -> Investigation:
        investigation = self.db.get(Investigation, investigation_id)
        if investigation is None:
            raise DomainError(
                "Investigation not found",
                "The requested investigation does not exist.",
                404,
            )
        self._require_open_case(self.get_case(investigation.case_id))
        update_data = payload.model_dump(exclude_unset=True)
        lead_id = update_data.get("lead_id")
        if lead_id is not None:
            lead = self.db.get(User, lead_id)
            if lead is None or not lead.is_active:
                raise DomainError(
                    "Lead not found",
                    "The investigation lead does not exist or is inactive.",
                    404,
                )
        for field, value in update_data.items():
            setattr(investigation, field, value)
        self.db.flush()
        return investigation

    def _require_open_case(self, case: Case) -> None:
        if case.status == CaseStatus.closed:
            raise DomainError(
                "Case closed",
                "Closed cases are read-only to preserve investigation integrity.",
                409,
            )

    def _content_fingerprint(self, content: dict) -> str:
        canonical = json.dumps(
            content,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()
