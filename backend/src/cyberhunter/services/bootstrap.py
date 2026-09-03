import logging

from sqlalchemy.orm import Session

from cyberhunter.core.config import Settings
from cyberhunter.domain.enums import UserRole
from cyberhunter.services.user_service import UserService

logger = logging.getLogger(__name__)


def ensure_initial_admin(db: Session, settings: Settings) -> None:
    if not settings.first_superuser_email or not settings.first_superuser_password:
        return

    users = UserService(db)
    existing = users.get_by_email(settings.first_superuser_email)
    if existing is not None:
        return

    users.create_user(
        email=settings.first_superuser_email,
        full_name="CYBERHUNTER Administrator",
        password=settings.first_superuser_password,
        role=UserRole.admin,
    )
    db.commit()
    logger.warning("created_initial_admin", extra={"email": settings.first_superuser_email})
