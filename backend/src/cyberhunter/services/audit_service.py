from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from cyberhunter.infrastructure.models import AuditEvent


class AuditService:
    def __init__(self, db: Session):
        self.db = db

    def record(
        self,
        *,
        action: str,
        resource_type: str,
        actor_id: UUID | None = None,
        resource_id: str | None = None,
        request_id: str | None = None,
        ip_address: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            ip_address=ip_address,
            event_metadata=metadata or {},
        )
        self.db.add(event)
        return event
