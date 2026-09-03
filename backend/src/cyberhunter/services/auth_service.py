from datetime import timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.core.config import Settings
from cyberhunter.core.errors import DomainError
from cyberhunter.core.security import (
    as_utc,
    create_access_token,
    create_opaque_token,
    hash_token,
    utc_now,
)
from cyberhunter.infrastructure.models import PasswordResetToken, RefreshSession, User
from cyberhunter.services.user_service import UserService


class AuthService:
    def __init__(self, db: Session, settings: Settings):
        self.db = db
        self.settings = settings

    def login(
        self,
        *,
        email: str,
        password: str,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[str, str, RefreshSession, User]:
        user = UserService(self.db).authenticate(email, password, self.settings)
        if user is None:
            raise DomainError(
                "Authentication failed",
                "The supplied email or password is incorrect.",
                401,
            )
        refresh_token = create_opaque_token()
        session = RefreshSession(
            user_id=user.id,
            refresh_token_hash=hash_token(refresh_token),
            user_agent=user_agent,
            ip_address=ip_address,
            expires_at=utc_now() + timedelta(days=self.settings.refresh_token_expire_days),
            last_used_at=utc_now(),
        )
        self.db.add(session)
        self.db.flush()
        access_token = create_access_token(
            self.settings,
            user.id,
            user.role.value,
            session.id,
            user.password_changed_at,
        )
        return access_token, refresh_token, session, user

    def refresh(self, refresh_token: str) -> tuple[str, str, RefreshSession, User]:
        session = self._active_session_for_token(refresh_token)
        user = session.user
        if not user.is_active:
            raise DomainError("Session invalid", "The user for this session is inactive.", 401)
        session.revoked_at = utc_now()
        new_refresh = create_opaque_token()
        new_session = RefreshSession(
            user_id=user.id,
            refresh_token_hash=hash_token(new_refresh),
            user_agent=session.user_agent,
            ip_address=session.ip_address,
            expires_at=utc_now() + timedelta(days=self.settings.refresh_token_expire_days),
            last_used_at=utc_now(),
        )
        self.db.add(new_session)
        self.db.flush()
        access_token = create_access_token(
            self.settings,
            user.id,
            user.role.value,
            new_session.id,
            user.password_changed_at,
        )
        return access_token, new_refresh, new_session, user

    def revoke(self, session_id: UUID, user_id: UUID) -> RefreshSession:
        session = self.db.scalar(
            select(RefreshSession).where(
                RefreshSession.id == session_id,
                RefreshSession.user_id == user_id,
            )
        )
        if session is None:
            raise DomainError("Session not found", "The requested session does not exist.", 404)
        session.revoked_at = utc_now()
        self.db.flush()
        return session

    def revoke_by_token(
        self,
        refresh_token: str,
        user_id: UUID | None = None,
    ) -> RefreshSession:
        session = self._active_session_for_token(refresh_token)
        if user_id is not None and session.user_id != user_id:
            raise DomainError("Session not found", "The requested session does not exist.", 404)
        session.revoked_at = utc_now()
        self.db.flush()
        return session

    def revoke_all_for_user(self, user_id: UUID) -> None:
        sessions = self.db.scalars(
            select(RefreshSession).where(
                RefreshSession.user_id == user_id,
                RefreshSession.revoked_at.is_(None),
            )
        )
        now = utc_now()
        for session in sessions:
            session.revoked_at = now

    def list_sessions(self, user_id: UUID) -> list[RefreshSession]:
        stmt = (
            select(RefreshSession)
            .where(RefreshSession.user_id == user_id)
            .order_by(RefreshSession.created_at.desc())
        )
        return list(self.db.scalars(stmt))

    def create_password_reset(self, email: str) -> tuple[User | None, str | None]:
        user = UserService(self.db).get_by_email(email)
        if user is None or not user.is_active:
            return None, None
        token = create_opaque_token()
        reset = PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=utc_now() + timedelta(minutes=self.settings.password_reset_expire_minutes),
        )
        self.db.add(reset)
        self.db.flush()
        return user, token

    def confirm_password_reset(self, token: str, new_password: str) -> User:
        reset = self.db.scalar(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(token))
        )
        if reset is None or reset.used_at is not None or as_utc(reset.expires_at) <= utc_now():
            raise DomainError(
                "Invalid reset token",
                "The password reset token is invalid or expired.",
                400,
            )
        user = reset.user
        UserService(self.db).set_password(user, new_password)
        self.revoke_all_for_user(user.id)
        reset.used_at = utc_now()
        self.db.flush()
        return user

    def _active_session_for_token(self, refresh_token: str) -> RefreshSession:
        session = self.db.scalar(
            select(RefreshSession).where(
                RefreshSession.refresh_token_hash == hash_token(refresh_token)
            )
        )
        if (
            session is None
            or session.revoked_at is not None
            or as_utc(session.expires_at) <= utc_now()
        ):
            raise DomainError("Session invalid", "The refresh token is invalid or expired.", 401)
        session.last_used_at = utc_now()
        return session
