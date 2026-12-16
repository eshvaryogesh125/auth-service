from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import require_role
from app.core.database import get_db
from app.core.exceptions import (
    EmailAlreadyExistsError,
    InvalidRoleError,
    UserNotFoundError,
)
from app.models import RefreshToken, Tenant, User
from app.schemas import AdminAssignRolesRequest, AdminCreateUserRequest
from app.services.auth_services import AuthService
from app.services.email_services import EmailService, get_email_service
from app.services.user_services import UserService

router = APIRouter()


async def _tenant_user(db: AsyncSession, user_id: UUID, admin: User) -> User:
    """Fetch a user, but only inside the calling admin's own tenant (404 otherwise)."""
    user = await db.get(User, user_id)
    if not user or user.tenant_id != admin.tenant_id:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: AdminCreateUserRequest,
    db: AsyncSession = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
    admin: User = Depends(require_role("admin")),
):
    tenant = await db.get(Tenant, admin.tenant_id)
    if body.tenant_slug is not None and body.tenant_slug != tenant.slug:
        raise HTTPException(status_code=403, detail="Cannot create users in another tenant")
    try:
        user = await UserService.register(
            db=db,
            email_service=email_service,
            email=body.email,
            password=body.password,
            tenant_slug=tenant.slug,
            roles_names=body.roles
        )
        await UserService.assign_roles(db, user.id, body.roles, tenant_id=admin.tenant_id)
    except EmailAlreadyExistsError as exc:
        raise HTTPException(status_code=409, detail="Email already registered") from exc
    except InvalidRoleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"user_id": str(user.id), "roles": body.roles}


@router.post("/users/{user_id}/deactivate", status_code=status.HTTP_200_OK)
async def deactivate_user(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    user = await _tenant_user(db, user_id, admin)
    user.is_active = False
    await AuthService.revoke_all_sessions(db=db, user_id=user.id)
    await db.commit()
    return {"message": "User deactivated"}


@router.post("/users/{user_id}/reactivate", status_code=status.HTTP_200_OK)
async def reactivate_user(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    user = await _tenant_user(db, user_id, admin)
    user.is_active = True
    await db.commit()
    return {"message": "User reactivated"}


@router.post("/users/{user_id}/force-password-reset", status_code=status.HTTP_200_OK)
async def force_password_reset(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    user = await _tenant_user(db, user_id, admin)
    await AuthService.revoke_all_sessions(db=db, user_id=user.id)
    await db.commit()
    await UserService.send_password_reset(user)
    return {"message": "Sessions revoked, password reset email sent"}


@router.get("/users/{user_id}/sessions")
async def get_user_sessions(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    user = await _tenant_user(db, user_id, admin)
    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.user_id == user.id,
            RefreshToken.revoked_at.is_(None),
        )
    )
    return [
        {"session_id": str(t.family_id), "device_info": t.device_info, "created_at": t.created_at}
        for t in result.scalars().all()
    ]


@router.put("/users/{user_id}/roles", status_code=status.HTTP_200_OK)
async def assign_roles(
    user_id: UUID,
    body: AdminAssignRolesRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    try:
        await UserService.assign_roles(
            db=db, user_id=user_id, role_names=body.roles, tenant_id=admin.tenant_id
        )
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc
    except InvalidRoleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"message": "Roles updated", "roles": body.roles}
