from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response
from fastapi.security import OAuth2PasswordRequestForm
from redis import Redis
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, settings_dependency
from cyberhunter.core.config import Settings
from cyberhunter.core.errors import DomainError
from cyberhunter.core.rate_limit import RateLimiter
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.models import RefreshSession, User
from cyberhunter.infrastructure.redis import get_redis
from cyberhunter.schemas.auth import (
    LogoutRequest,
    PasswordResetConfirm,
    PasswordResetIssued,
    PasswordResetRequest,
    ProfileUpdate,
    RefreshRequest,
    RegisterRequest,
    SessionRead,
    TokenResponse,
    UserRead,
)
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.auth_service import AuthService
from cyberhunter.services.user_service import UserService

router = APIRouter()


@router.post(
    "/register",
    response_model=UserRead,
    status_code=201,
    summary="Register a viewer account",
    description="Creates a self-service Viewer account. Admins can elevate roles separately.",
)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
) -> User:
    RateLimiter(redis_client, settings).check(request, "auth-register")
    if not settings.allow_self_registration:
        raise DomainError(
            "Registration disabled",
            "Self-service registration is disabled for this deployment.",
            403,
        )
    user = UserService(db).create_user(
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
        role=UserRole.viewer,
    )
    AuditService(db).record(
        actor_id=user.id,
        action="user.registered",
        resource_type="user",
        resource_id=str(user.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(user)
    return user


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate with email and password",
    description="Issues a short-lived JWT access token and an opaque refresh token session.",
)
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
) -> TokenResponse:
    RateLimiter(redis_client, settings).check(request, "auth-login")
    audit = AuditService(db)
    try:
        access_token, refresh_token, session, user = AuthService(db, settings).login(
            email=form.username,
            password=form.password,
            user_agent=request.headers.get("user-agent"),
            ip_address=request.client.host if request.client else None,
        )
    except Exception:
        audit.record(
            action="auth.login_failed",
            resource_type="user",
            request_id=getattr(request.state, "request_id", None),
            ip_address=request.client.host if request.client else None,
            metadata={"email": form.username.lower()},
        )
        db.commit()
        raise

    audit.record(
        actor_id=user.id,
        action="auth.login_succeeded",
        resource_type="user",
        resource_id=str(session.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        session_id=session.id,
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate a refresh token",
    description="Validates an active refresh token, revokes it, and returns a new session.",
)
def refresh(
    payload: RefreshRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
) -> TokenResponse:
    RateLimiter(redis_client, settings).check(request, "auth-refresh")
    access_token, refresh_token, session, user = AuthService(db, settings).refresh(
        payload.refresh_token
    )
    AuditService(db).record(
        actor_id=user.id,
        action="auth.refresh_rotated",
        resource_type="session",
        resource_id=str(session.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        session_id=session.id,
    )


@router.post(
    "/logout",
    status_code=204,
    summary="Revoke the current refresh session",
    description="Revokes the supplied refresh token session while leaving audit evidence.",
)
def logout(
    payload: LogoutRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
) -> Response:
    if payload.refresh_token:
        session = AuthService(db, settings).revoke_by_token(payload.refresh_token)
        AuditService(db).record(
            actor_id=session.user_id,
            action="auth.logout",
            resource_type="session",
            resource_id=str(session.id),
            request_id=getattr(request.state, "request_id", None),
            ip_address=request.client.host if request.client else None,
        )
    db.commit()
    return Response(status_code=204)


@router.get(
    "/me",
    response_model=UserRead,
    summary="Read the authenticated profile",
    description="Returns the current user's identity, role, and account status.",
)
def me(user: User = Depends(current_user)) -> User:
    return user


@router.patch(
    "/me",
    response_model=UserRead,
    summary="Update the authenticated profile",
    description="Allows the authenticated user to update their display name.",
)
def update_profile(
    payload: ProfileUpdate,
    db: Session = Depends(db_dependency),
    user: User = Depends(current_user),
) -> User:
    updated = UserService(db).update_user(user.id, full_name=payload.full_name)
    db.commit()
    db.refresh(updated)
    return updated


@router.get(
    "/sessions",
    response_model=list[SessionRead],
    summary="List refresh sessions",
    description="Lists the authenticated user's refresh-token sessions.",
)
def list_sessions(
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    user: User = Depends(current_user),
) -> list[RefreshSession]:
    return AuthService(db, settings).list_sessions(user.id)


@router.delete(
    "/sessions/{session_id}",
    status_code=204,
    summary="Revoke a refresh session",
    description="Revokes one of the authenticated user's refresh sessions.",
)
def revoke_session(
    session_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    settings: Settings = Depends(settings_dependency),
    user: User = Depends(current_user),
) -> Response:
    session = AuthService(db, settings).revoke(session_id, user.id)
    AuditService(db).record(
        actor_id=user.id,
        action="auth.session_revoked",
        resource_type="session",
        resource_id=str(session.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return Response(status_code=204)


@router.post(
    "/password-reset/request",
    response_model=PasswordResetIssued,
    summary="Request a password reset",
    description="Creates a password reset token when the email belongs to an active user.",
)
def request_password_reset(
    payload: PasswordResetRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
) -> PasswordResetIssued:
    RateLimiter(redis_client, settings).check(request, "auth-password-reset")
    user, token = AuthService(db, settings).create_password_reset(payload.email)
    if user:
        AuditService(db).record(
            actor_id=user.id,
            action="auth.password_reset_requested",
            resource_type="user",
            resource_id=str(user.id),
            request_id=getattr(request.state, "request_id", None),
            ip_address=request.client.host if request.client else None,
        )
    db.commit()
    return PasswordResetIssued(
        message="If the account exists, reset instructions have been issued.",
        reset_token=token if not settings.is_production else None,
    )


@router.post(
    "/password-reset/confirm",
    status_code=204,
    summary="Confirm a password reset",
    description="Consumes a password reset token and replaces the account password.",
)
def confirm_password_reset(
    payload: PasswordResetConfirm,
    request: Request,
    db: Session = Depends(db_dependency),
    redis_client: Redis = Depends(get_redis),
    settings: Settings = Depends(settings_dependency),
) -> Response:
    RateLimiter(redis_client, settings).check(request, "auth-password-reset-confirm")
    user = AuthService(db, settings).confirm_password_reset(payload.token, payload.new_password)
    AuditService(db).record(
        actor_id=user.id,
        action="auth.password_reset_completed",
        resource_type="user",
        resource_id=str(user.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return Response(status_code=204)
