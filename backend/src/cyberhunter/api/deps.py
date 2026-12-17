from collections.abc import Generator
from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from cyberhunter.core.config import Settings, get_settings
from cyberhunter.core.security import as_utc, decode_access_token, utc_now
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.database import get_db
from cyberhunter.infrastructure.models import RefreshSession, User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def settings_dependency() -> Settings:
    return get_settings()


def db_dependency() -> Generator[Session, None, None]:
    yield from get_db()


def current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
) -> User:
    try:
        claims = decode_access_token(settings, token)
        user_id = UUID(claims["sub"])
        session_id = UUID(claims["sid"])
        raw_pwd = claims.get("pwd")
        password_version = int(raw_pwd) if raw_pwd is not None else None
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.get(User, user_id)
    session = db.get(RefreshSession, session_id)
    password_changed_at = (
        int(as_utc(user.password_changed_at).timestamp() * 1_000_000)
        if user is not None and user.password_changed_at is not None
        else None
    )
    if (
        user is None
        or not user.is_active
        or session is None
        or session.user_id != user.id
        or session.revoked_at is not None
        or as_utc(session.expires_at) <= utc_now()
        or password_changed_at != password_version
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*roles: UserRole):
    def dependency(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action.",
            )
        return user

    return dependency
