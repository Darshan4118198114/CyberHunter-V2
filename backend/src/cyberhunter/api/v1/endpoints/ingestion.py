from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Query, Request, UploadFile
from redis import Redis
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles, settings_dependency
from cyberhunter.core.config import Settings
from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import TelemetryFormat, TelemetrySource, UserRole
from cyberhunter.infrastructure.models import TelemetryIngestion, User
from cyberhunter.infrastructure.queue import QueueBroker
from cyberhunter.infrastructure.redis import get_redis
from cyberhunter.ingestion.registry import parser_registry
from cyberhunter.schemas.ingestion import IngestionRead, PluginRead
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.ingestion_service import IngestionService, process_ingestion_task

router = APIRouter()
WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.get(
    "/plugins",
    response_model=list[PluginRead],
    summary="List ingestion plugins",
    description="Lists available telemetry parser plugins and supported formats.",
)
def list_plugins(_: User = Depends(current_user)) -> list[PluginRead]:
    return [
        PluginRead(
            name=parser.name,
            source_type=parser.source_type,
            supported_formats=sorted(parser.supported_formats),
            description=parser.description,
        )
        for parser in parser_registry.list()
    ]


@router.get(
    "",
    response_model=list[IngestionRead],
    summary="List ingestion jobs",
    description="Lists telemetry ingestion jobs and their processing outcomes.",
)
def list_ingestions(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[TelemetryIngestion]:
    return IngestionService(db).list_ingestions(limit=limit, offset=offset)


@router.get(
    "/{ingestion_id}",
    response_model=IngestionRead,
    summary="Get ingestion job status",
    description="Returns processing status, record counts, and validation errors for an upload.",
)
def get_ingestion(
    ingestion_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> TelemetryIngestion:
    ingestion = db.get(TelemetryIngestion, ingestion_id)
    if ingestion is None:
        raise DomainError("Ingestion not found", "The ingestion job does not exist.", 404)
    return ingestion


@router.post(
    "/upload",
    response_model=IngestionRead,
    status_code=202,
    summary="Upload telemetry",
    description=(
        "Uploads telemetry, validates the parser plugin, queues background processing, "
        "and creates immutable evidence records from normalized events."
    ),
)
async def upload_telemetry(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    source_type: TelemetrySource = Form(...),
    file_format: TelemetryFormat = Form(...),
    case_id: UUID | None = Form(default=None),
    process_now: bool = Form(default=False),
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> TelemetryIngestion:
    content = await file.read(settings.max_upload_bytes + 1)
    if len(content) > settings.max_upload_bytes:
        raise DomainError(
            "Upload too large",
            "The telemetry file exceeds the configured limit.",
            413,
        )
    service = IngestionService(db)
    ingestion = service.create_upload(
        filename=file.filename or "telemetry-upload",
        source_type=source_type,
        file_format=file_format,
        content=content,
        actor=actor,
        case_id=case_id,
    )
    AuditService(db).record(
        actor_id=actor.id,
        action="telemetry.uploaded",
        resource_type="telemetry_ingestion",
        resource_id=str(ingestion.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"filename": ingestion.filename, "source_type": source_type.value},
    )
    if process_now:
        service.process_upload(ingestion.id, content)
    db.commit()
    db.refresh(ingestion)
    if not process_now:
        if settings.embedded_mode:
            background_tasks.add_task(process_ingestion_task, ingestion.id)
        else:
            QueueBroker(redis_client).enqueue_ingestion(str(ingestion.id))
    return ingestion
