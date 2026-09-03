from datetime import timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.core.config import Settings
from cyberhunter.core.errors import DomainError
from cyberhunter.core.security import (
    as_utc,
    consume_password_verification_time,
    hash_password,
    utc_now,
    validate_password_strength,
    verify_password,
)
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.models import User


class UserService:
    def __init__(self, db: Session):
        self.db = db

    def get_by_email(self, email: str) -> User | None:
        return self.db.scalar(select(User).where(User.email == email.lower()))

    def get(self, user_id: UUID) -> User:
        user = self.db.get(User, user_id)
        if user is None:
            raise DomainError("User not found", "The requested user does not exist.", 404)
        return user

    def list_users(self, *, limit: int = 100, offset: int = 0) -> list[User]:
        stmt = select(User).order_by(User.created_at.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt))

    def create_user(
        self,
        *,
        email: str,
        full_name: str,
        password: str,
        role: UserRole = UserRole.analyst,
    ) -> User:
        if self.get_by_email(email) is not None:
            raise DomainError("Email already registered", "A user already exists with this email.")
        try:
            validate_password_strength(password)
        except ValueError as exc:
            raise DomainError("Weak password", str(exc)) from exc
        user = User(
            email=email.lower(),
            full_name=full_name,
            hashed_password=hash_password(password),
            role=role,
            is_active=True,
            password_changed_at=utc_now(),
        )
        self.db.add(user)
        self.db.flush()
        return user

    def authenticate(self, email: str, password: str, settings: Settings) -> User | None:
        user = self.get_by_email(email)
        if user is None:
            consume_password_verification_time(password)
            return None
        if not user.is_active:
            consume_password_verification_time(password)
            return None
        now = utc_now()
        if user.locked_until is not None and as_utc(user.locked_until) > now:
            raise DomainError(
                "Account locked",
                "This account is temporarily locked because of failed sign-in attempts.",
                423,
            )
        if not verify_password(password, user.hashed_password):
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= settings.account_lockout_attempts:
                user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
            return None
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now
        return user

    def update_user(
        self,
        user_id: UUID,
        *,
        full_name: str | None = None,
        role: UserRole | None = None,
        is_active: bool | None = None,
    ) -> User:
        user = self.get(user_id)
        if full_name is not None:
            user.full_name = full_name
        if role is not None:
            user.role = role
        if is_active is not None:
            user.is_active = is_active
        self.db.flush()
        return user

    def set_password(self, user: User, password: str) -> None:
        try:
            validate_password_strength(password)
        except ValueError as exc:
            raise DomainError("Weak password", str(exc)) from exc
        user.hashed_password = hash_password(password)
        user.password_changed_at = utc_now()
        user.failed_login_attempts = 0
        user.locked_until = None

    def unlock_user(self, user_id: UUID) -> User:
        user = self.get(user_id)
        user.failed_login_attempts = 0
        user.locked_until = None
        self.db.flush()
        return user
