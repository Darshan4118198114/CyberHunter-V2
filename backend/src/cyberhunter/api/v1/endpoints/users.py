from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from cyberhunter.api.deps import db_dependency, require_roles
from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.models import User
from cyberhunter.schemas.auth import UserCreate, UserRead, UserUpdate
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.user_service import UserService

router = APIRouter()
ASSIGNMENT_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.get(
    "",
    response_model=list[UserRead],
    summary="List platform users",
    description="Lists platform users for case assignment and administration.",
)
def list_users(
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_dependency),
    _: User = Depends(require_roles(*ASSIGNMENT_ROLES)),
) -> list[User]:
    return UserService(db).list_users(limit=limit, offset=offset)


@router.post(
    "",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a platform user",
    description="Admin-only endpoint to create users with explicit RBAC roles.",
)
def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(UserRole.admin)),
) -> User:
    user = UserService(db).create_user(
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
        role=payload.role,
    )
    AuditService(db).record(
        actor_id=actor.id,
        action="user.created",
        resource_type="user",
        resource_id=str(user.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"role": user.role.value},
    )
    db.commit()
    db.refresh(user)
    return user


@router.patch(
    "/{user_id}",
    response_model=UserRead,
    summary="Update a platform user",
    description="Admin-only endpoint to update profile, activation state, and RBAC role.",
)
def update_user(
    user_id: UUID,
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(UserRole.admin)),
) -> User:
    user = UserService(db).update_user(
        user_id,
        full_name=payload.full_name,
        role=payload.role,
        is_active=payload.is_active,
    )
    AuditService(db).record(
        actor_id=actor.id,
        action="user.updated",
        resource_type="user",
        resource_id=str(user.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata=payload.model_dump(exclude_unset=True, mode="json"),
    )
    db.commit()
    db.refresh(user)
    return user


@router.post(
    "/{user_id}/unlock",
    response_model=UserRead,
    summary="Unlock a user account",
    description="Admin-only endpoint that clears account lockout state.",
)
def unlock_user(
    user_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(UserRole.admin)),
) -> User:
    user = UserService(db).unlock_user(user_id)
    AuditService(db).record(
        actor_id=actor.id,
        action="user.unlocked",
        resource_type="user",
        resource_id=str(user.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(user)
    return user


@router.delete(
    "/{user_id}",
    status_code=204,
    summary="Deactivate a platform user",
    description="Admin-only soft delete that disables login without removing audit history.",
)
def deactivate_user(
    user_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(UserRole.admin)),
) -> Response:
    user = UserService(db).update_user(user_id, is_active=False)
    AuditService(db).record(
        actor_id=actor.id,
        action="user.deactivated",
        resource_type="user",
        resource_id=str(user.id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return Response(status_code=204)
