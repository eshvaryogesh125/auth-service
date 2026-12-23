from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import require_role
from app.core.database import get_db
from app.core.exceptions import (
    EmailAlreadyExistsError,
    InvalidRoleError,
    LastActiveAdminError,
    PasswordPolicyError,
    UserNotFoundError,
)
from app.models import RefreshToken, Role, Tenant, User, UserRole
from app.schemas import AdminAssignRolesRequest, AdminCreateUserRequest
from app.services.auth_services import AuthService
from app.services.user_services import UserService

router = APIRouter()


async def _tenant_user(db: AsyncSession, user_id: UUID, admin: User) -> User:
    """Fetch a user, but only inside the calling admin's own tenant (404 otherwise)."""
    user = await db.get(User, user_id)
    if not user or user.tenant_id != admin.tenant_id:
        raise HTTPException(status_code=404, detail="User not found")
    return user


async def _lock_tenant(db: AsyncSession, tenant_id: UUID) -> None:
    await db.execute(
        select(Tenant.id).where(Tenant.id == tenant_id).with_for_update()
    )


async def _active_admin_count(db: AsyncSession, tenant_id: UUID) -> int:
    result = await db.execute(
        select(func.count(User.id))
        .select_from(User)
        .join(UserRole, UserRole.user_id == User.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(
            User.tenant_id == tenant_id,
            User.is_active.is_(True),
            Role.name == "admin",
        )
    )
    return result.scalar_one()


async def _user_has_admin_role(
    db: AsyncSession, user_id: UUID, tenant_id: UUID
) -> bool:
    result = await db.execute(
        select(Role.id)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(
            UserRole.user_id == user_id,
            Role.tenant_id == tenant_id,
            Role.name == "admin",
        )
    )
    return result.scalar_one_or_none() is not None


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: AdminCreateUserRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    tenant = await db.get(Tenant, admin.tenant_id)
    if body.tenant_slug is not None and body.tenant_slug != tenant.slug:
        raise HTTPException(status_code=403, detail="Cannot create users in another tenant")
    try:
        user = await UserService.register(
            db=db,
            email=body.email,
            password=body.password,
            tenant_slug=tenant.slug,
            roles_names=body.roles
        )
    except EmailAlreadyExistsError as exc:
        raise HTTPException(status_code=409, detail="Email already registered") from exc
    except InvalidRoleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"user_id": str(user.id), "roles": body.roles}


@router.post("/users/{user_id}/deactivate", status_code=status.HTTP_200_OK)
async def deactivate_user(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    await _lock_tenant(db, admin.tenant_id)
    user = await _tenant_user(db, user_id, admin)
    if user.id == admin.id:
        raise HTTPException(status_code=409, detail="Admins cannot deactivate themselves")
    if (
        user.is_active
        and await _user_has_admin_role(db, user.id, admin.tenant_id)
        and await _active_admin_count(db, admin.tenant_id) <= 1
    ):
        raise HTTPException(status_code=409, detail="Cannot deactivate the last active admin")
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
    user.must_reset = True
    await AuthService.revoke_all_sessions(db=db, user_id=user.id)
    await db.commit()
    await UserService.send_password_reset(user)
    return {"message": "Password reset required; email delivery was attempted"}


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
            RefreshToken.used_at.is_(None),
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
    await _lock_tenant(db, admin.tenant_id)
    user = await _tenant_user(db, user_id, admin)
    requested_roles = {role.strip().lower() for role in body.roles}
    if user.id == admin.id and "admin" not in requested_roles:
        raise HTTPException(status_code=409, detail="Admins cannot remove their own admin role")
    if (
        user.is_active
        and "admin" not in requested_roles
        and await _user_has_admin_role(db, user.id, admin.tenant_id)
        and await _active_admin_count(db, admin.tenant_id) <= 1
    ):
        raise HTTPException(status_code=409, detail="Cannot remove the last active admin")

    try:
        await UserService.assign_roles(
            db=db, user_id=user_id, role_names=body.roles, tenant_id=admin.tenant_id
        )
    except LastActiveAdminError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc
    except InvalidRoleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"message": "Roles updated", "roles": body.roles}
