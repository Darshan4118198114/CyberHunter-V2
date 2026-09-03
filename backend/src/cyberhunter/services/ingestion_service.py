import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import PurePath
from uuid import UUID

from sqlalchemy.orm import Session

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import (
    CaseStatus,
    EvidenceKind,
    EvidenceStatus,
    IngestionStatus,
    Severity,
    TelemetryFormat,
    TelemetrySource,
)
from cyberhunter.infrastructure.database import SessionLocal
from cyberhunter.infrastructure.models import Case, Evidence, TelemetryIngestion, User
from cyberhunter.ingestion.contracts import NormalizedTelemetry
from cyberhunter.ingestion.registry import parser_registry

logger = logging.getLogger(__name__)


class IngestionService:
    def __init__(self, db: Session):
        self.db = db

    def create_upload(
        self,
        *,
        filename: str,
        source_type: TelemetrySource,
        file_format: TelemetryFormat,
        content: bytes,
        actor: User,
        case_id: UUID | None,
    ) -> TelemetryIngestion:
        if case_id is None:
            case = Case(
                title=f"Telemetry ingestion: {PurePath(filename).name}",
                description=f"Case created from uploaded telemetry file {PurePath(filename).name}.",
                severity=Severity.medium,
                status=CaseStatus.open,
                created_by_id=actor.id,
            )
            self.db.add(case)
            self.db.flush()
            case_id = case.id
        elif self.db.get(Case, case_id) is None:
            raise DomainError("Case not found", "The target ingestion case does not exist.", 404)

        ingestion = TelemetryIngestion(
            case_id=case_id,
            source_type=source_type,
            file_format=file_format,
            filename=PurePath(filename).name[:260] or "telemetry-upload",
            payload=content,
            payload_sha256=hashlib.sha256(content).hexdigest(),
            status=IngestionStatus.queued,
            errors=[],
            created_by_id=actor.id,
        )
        self.db.add(ingestion)
        self.db.flush()
        return ingestion

    def process_upload(
        self,
        ingestion_id: UUID,
        content: bytes | None = None,
    ) -> TelemetryIngestion:
        ingestion = self.db.get(TelemetryIngestion, ingestion_id)
        if ingestion is None:
            raise DomainError("Ingestion not found", "The ingestion job does not exist.", 404)
        ingestion.status = IngestionStatus.processing
        self.db.flush()

        upload = content if content is not None else ingestion.payload
        if upload is None:
            return self._fail_ingestion(
                ingestion,
                "load",
                "The durable upload payload is unavailable.",
            )
        if hashlib.sha256(upload).hexdigest() != ingestion.payload_sha256:
            return self._fail_ingestion(
                ingestion,
                "integrity",
                "The uploaded telemetry failed its SHA-256 integrity check.",
            )

        parser = parser_registry.get(ingestion.source_type)
        try:
            parser.validate(upload, ingestion.file_format)
            raw_records = parser.parse(upload, ingestion.file_format)
        except DomainError as exc:
            return self._fail_ingestion(ingestion, "parse", exc.detail)

        errors: list[dict[str, str | int]] = []
        accepted = 0
        fingerprints: set[str] = set()
        for raw in raw_records:
            try:
                normalized = parser.normalize(raw)
                fingerprint = self._record_fingerprint(normalized)
                if fingerprint in fingerprints:
                    errors.append(
                        {
                            "stage": "deduplicate",
                            "line_number": raw.line_number,
                            "message": "Duplicate telemetry record ignored.",
                        }
                    )
                    continue
                fingerprints.add(fingerprint)
                self._create_evidence(ingestion, normalized, raw.line_number, fingerprint)
                accepted += 1
            except Exception:
                logger.exception(
                    "telemetry_normalization_failed",
                    extra={"ingestion_id": str(ingestion.id), "line_number": raw.line_number},
                )
                errors.append(
                    {
                        "stage": "normalize",
                        "line_number": raw.line_number,
                        "message": "The telemetry record could not be normalized.",
                    }
                )

        ingestion.total_records = len(raw_records)
        ingestion.accepted_records = accepted
        ingestion.rejected_records = len(errors)
        ingestion.errors = errors
        ingestion.completed_at = datetime.now(UTC)
        ingestion.status = IngestionStatus.completed if accepted else IngestionStatus.failed
        ingestion.payload = None
        self.db.flush()
        return ingestion

    def _create_evidence(
        self,
        ingestion: TelemetryIngestion,
        normalized: NormalizedTelemetry,
        line_number: int,
        fingerprint: str,
    ) -> Evidence:
        evidence = Evidence(
            case_id=ingestion.case_id,
            kind=self._evidence_kind(ingestion.source_type),
            status=EvidenceStatus.active,
            source=f"{ingestion.source_type.value}:{normalized.source}",
            summary=normalized.summary,
            content=normalized.raw,
            evidence_metadata={
                **normalized.metadata,
                "ingestion_id": str(ingestion.id),
                "ingestion_sha256": ingestion.payload_sha256,
                "record_sha256": fingerprint,
                "source_line": line_number,
                "event_type": normalized.event_type,
                "observables": normalized.observables,
            },
            tags=sorted(set([*normalized.tags, ingestion.source_type.value, "telemetry"])),
            confidence=normalized.confidence,
            observed_at=normalized.timestamp,
            created_by_id=ingestion.created_by_id,
        )
        self.db.add(evidence)
        return evidence

    def _record_fingerprint(self, normalized: NormalizedTelemetry) -> str:
        canonical = json.dumps(
            normalized.raw,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _fail_ingestion(
        self,
        ingestion: TelemetryIngestion,
        stage: str,
        message: str,
    ) -> TelemetryIngestion:
        ingestion.status = IngestionStatus.failed
        ingestion.errors = [{"stage": stage, "message": message}]
        ingestion.completed_at = datetime.now(UTC)
        ingestion.payload = None
        self.db.flush()
        return ingestion

    def _evidence_kind(self, source_type: TelemetrySource) -> EvidenceKind:
        if source_type in {TelemetrySource.zeek, TelemetrySource.suricata}:
            return EvidenceKind.network_event
        return EvidenceKind.log

    def list_ingestions(self, *, limit: int = 50, offset: int = 0) -> list[TelemetryIngestion]:
        return (
            self.db.query(TelemetryIngestion)
            .order_by(TelemetryIngestion.created_at.desc())
            .limit(limit)
            .offset(offset)
            .all()
        )


def process_ingestion_task(ingestion_id: UUID) -> None:
    with SessionLocal() as db:
        IngestionService(db).process_upload(ingestion_id)
        db.commit()
