from typing import Any
from uuid import UUID

from elasticsearch import Elasticsearch
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import EvidenceStatus
from cyberhunter.infrastructure.models import IOC, Case, Evidence, Observation
from cyberhunter.schemas.enterprise import (
    AdvancedSearchHit,
    AdvancedSearchRequest,
    AdvancedSearchResponse,
)


class SearchService:
    def __init__(self, db: Session, client: Elasticsearch):
        self.db = db
        self.client = client

    def index_case(self, case_id: UUID) -> dict[str, int]:
        case = self.db.get(Case, case_id)
        if case is None:
            raise DomainError("Case not found", "The case to index does not exist.", 404)
        indexed = 0
        self._index("cases", str(case.id), self._case_doc(case))
        indexed += 1
        evidence = self.db.scalars(
            select(Evidence).where(
                Evidence.case_id == case_id,
                Evidence.status == EvidenceStatus.active,
            )
        ).all()
        for evidence_item in evidence:
            self._index("evidence", str(evidence_item.id), self._evidence_doc(evidence_item))
            indexed += 1
        observations = self.db.scalars(
            select(Observation).where(Observation.case_id == case_id)
        ).all()
        for observation_item in observations:
            self._index(
                "observations",
                str(observation_item.id),
                self._observation_doc(observation_item),
            )
            indexed += 1
        iocs = self.db.scalars(select(IOC).where(IOC.case_id == case_id)).all()
        for ioc_item in iocs:
            self._index("iocs", str(ioc_item.id), self._ioc_doc(ioc_item))
            indexed += 1
        return {"indexed": indexed}

    def search(self, request: AdvancedSearchRequest) -> AdvancedSearchResponse:
        try:
            hits = self._search_elasticsearch(request)
            return AdvancedSearchResponse(query=request.query, backend="elasticsearch", hits=hits)
        except Exception:
            hits = self._search_database(request)
            return AdvancedSearchResponse(
                query=request.query,
                backend="database_fallback",
                hits=hits,
            )

    def _search_elasticsearch(self, request: AdvancedSearchRequest) -> list[AdvancedSearchHit]:
        query: dict[str, Any] = {
            "bool": {
                "must": [
                    {
                        "multi_match": {
                            "query": request.query,
                            "fields": ["title^3", "summary^2", "content", "tags", "source"],
                        }
                    }
                ],
            }
        }
        if request.case_id:
            query["bool"]["filter"] = [{"term": {"case_id.keyword": str(request.case_id)}}]
        result = self.client.search(
            index=",".join(request.indexes),
            query=query,
            size=request.limit,
            ignore_unavailable=True,
        )
        hits: list[AdvancedSearchHit] = []
        for item in result["hits"]["hits"]:
            source = item["_source"]
            hits.append(
                AdvancedSearchHit(
                    index=item["_index"],
                    id=item["_id"],
                    score=float(item.get("_score") or 0),
                    title=str(source.get("title") or source.get("summary") or item["_id"]),
                    excerpt=str(source.get("summary") or source.get("content") or "")[:500],
                    case_id=UUID(source["case_id"]) if source.get("case_id") else None,
                    source=source,
                )
            )
        return hits

    def _search_database(self, request: AdvancedSearchRequest) -> list[AdvancedSearchHit]:
        escaped = (
            request.query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        query = f"%{escaped}%"
        hits: list[AdvancedSearchHit] = []
        if "cases" in request.indexes:
            case_stmt = select(Case).where(
                or_(
                    Case.title.ilike(query, escape="\\"),
                    Case.description.ilike(query, escape="\\"),
                )
            )
            if request.case_id:
                case_stmt = case_stmt.where(Case.id == request.case_id)
            for case_item in self.db.scalars(case_stmt.limit(request.limit)).all():
                hits.append(
                    self._hit(
                        "cases",
                        case_item.id,
                        case_item.title,
                        case_item.description,
                        case_item.id,
                        1.0,
                    )
                )
        remaining = max(request.limit - len(hits), 0)
        if remaining and "evidence" in request.indexes:
            evidence_stmt = select(Evidence).where(
                Evidence.status == EvidenceStatus.active,
                or_(
                    Evidence.summary.ilike(query, escape="\\"),
                    Evidence.source.ilike(query, escape="\\"),
                ),
            )
            if request.case_id:
                evidence_stmt = evidence_stmt.where(Evidence.case_id == request.case_id)
            for evidence_item in self.db.scalars(evidence_stmt.limit(remaining)).all():
                hits.append(
                    self._hit(
                        "evidence",
                        evidence_item.id,
                        evidence_item.summary,
                        evidence_item.source,
                        evidence_item.case_id,
                        0.8,
                    )
                )
        remaining = max(request.limit - len(hits), 0)
        if remaining and "observations" in request.indexes:
            observation_stmt = select(Observation).where(
                or_(
                    Observation.value.ilike(query, escape="\\"),
                    Observation.source.ilike(query, escape="\\"),
                )
            )
            if request.case_id:
                observation_stmt = observation_stmt.where(
                    Observation.case_id == request.case_id
                )
            for observation_item in self.db.scalars(observation_stmt.limit(remaining)).all():
                hits.append(
                    self._hit(
                        "observations",
                        observation_item.id,
                        observation_item.value,
                        observation_item.source,
                        observation_item.case_id,
                        0.7,
                    )
                )
        remaining = max(request.limit - len(hits), 0)
        if remaining and "iocs" in request.indexes:
            ioc_stmt = select(IOC).where(
                or_(
                    IOC.value.ilike(query, escape="\\"),
                    IOC.normalized_value.ilike(query, escape="\\"),
                )
            )
            if request.case_id:
                ioc_stmt = ioc_stmt.where(IOC.case_id == request.case_id)
            for ioc_item in self.db.scalars(ioc_stmt.limit(remaining)).all():
                hits.append(
                    self._hit(
                        "iocs",
                        ioc_item.id,
                        ioc_item.value,
                        ioc_item.ioc_type.value,
                        ioc_item.case_id,
                        0.6,
                    )
                )
        return hits

    def _index(self, index: str, item_id: str, document: dict[str, Any]) -> None:
        self.client.index(index=index, id=item_id, document=document, refresh=False)

    def _case_doc(self, case: Case) -> dict[str, Any]:
        return {
            "title": case.title,
            "summary": case.description,
            "case_id": str(case.id),
            "severity": case.severity.value,
            "status": case.status.value,
            "updated_at": case.updated_at.isoformat(),
        }

    def _evidence_doc(self, evidence: Evidence) -> dict[str, Any]:
        return {
            "title": evidence.summary,
            "summary": evidence.summary,
            "source": evidence.source,
            "content": str(evidence.content),
            "metadata": evidence.evidence_metadata,
            "tags": evidence.tags,
            "case_id": str(evidence.case_id),
            "confidence": evidence.confidence,
        }

    def _observation_doc(self, observation: Observation) -> dict[str, Any]:
        return {
            "title": observation.value,
            "summary": observation.value,
            "source": observation.source,
            "metadata": observation.observation_metadata,
            "case_id": str(observation.case_id),
        }

    def _ioc_doc(self, ioc: IOC) -> dict[str, Any]:
        return {
            "title": ioc.value,
            "summary": ioc.normalized_value,
            "source": ioc.source,
            "case_id": str(ioc.case_id) if ioc.case_id else None,
            "ioc_type": ioc.ioc_type.value,
            "confidence": ioc.confidence,
        }

    def _hit(
        self,
        index: str,
        item_id: UUID,
        title: str,
        excerpt: str,
        case_id: UUID | None,
        score: float,
    ) -> AdvancedSearchHit:
        return AdvancedSearchHit(
            index=index,
            id=str(item_id),
            score=score,
            title=title,
            excerpt=excerpt[:500],
            case_id=case_id,
            source={},
        )
