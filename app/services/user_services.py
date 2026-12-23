import uuid

from starlette.concurrency import run_in_threadpool
from sqlalchemy import delete, func, select
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password, verify_password
from app.core.redis import SingleUseTokenService
from app.core.exceptions import (
    EmailAlreadyExistsError,
    InvalidCurrentPasswordError,
    InvalidRoleError,
    InvalidOrExpiredTokenError,
    LastActiveAdminError,
    PasswordPolicyError,
    TenantNotFoundError,
    UserNotFoundError,
)
from app.models import Role, User, Tenant, UserRole
from app.services.auth_services import AuthService
from app.core.logging import logger
from app.core.settings import settings
from app.tasks.email_tasks import send_password_reset_email, send_email_task

EMAIL_VERIFY_TTL_SECONDS = 60 * 60 * 24  # 24h
PASSWORD_RESET_TTL_SECONDS = 15 * 60  # 15m
ALLOWED_ROLES = {"admin", "member", "viewer"}
DEFAULT_ROLE = "member"


def validate_password(password: str, tenant_config: dict) -> None:
    policy = tenant_config.get("password_policy", {})
    if not isinstance(policy, dict):
        raise PasswordPolicyError("Invalid tenant password policy")

    min_length = policy.get("min_length", 8)
    if isinstance(min_length, bool) or not isinstance(min_length, int) or not 8 <= min_length <= 72:
        raise PasswordPolicyError("Invalid tenant password policy")
    if type(policy.get("require_uppercase", True)) is not bool:
        raise PasswordPolicyError("Invalid tenant password policy")
    if type(policy.get("require_digit", True)) is not bool:
        raise PasswordPolicyError("Invalid tenant password policy")
    if type(policy.get("require_special", True)) is not bool:
        raise PasswordPolicyError("Invalid tenant password policy")

    try:
        password_bytes = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PasswordPolicyError("Password contains invalid characters") from exc
    if len(password_bytes) > 72:
        raise PasswordPolicyError("Password must not exceed 72 UTF-8 bytes")
    if len(password) < min_length:
        raise PasswordPolicyError(f"Password must be at least {min_length} characters long")
    if policy.get("require_uppercase", True) and not any(char.isupper() for char in password):
        raise PasswordPolicyError("Password must contain an uppercase letter")
    if policy.get("require_digit", True) and not any(char.isdigit() for char in password):
        raise PasswordPolicyError("Password must contain a digit")
    if policy.get("require_special", True) and not any(
        not char.isalnum() and not char.isspace() for char in password
    ):
        raise PasswordPolicyError("Password must contain a special character")


class UserService:

    @staticmethod
    async def register(
        db: AsyncSession,
        email: str,
        password: str,
        tenant_slug: str,
        roles_names: list[str] | None = None,
    ) -> User:

        normalized_email = email.strip().lower()
        tenant_slug = tenant_slug.strip()

        result = await db.execute(select(Tenant).where(Tenant.slug == tenant_slug))
        tenant = result.scalar_one_or_none()

        if not tenant:
            raise TenantNotFoundError()

        validate_password(password, tenant.config)

        user_exists = await db.execute(select(User).where(User.tenant_id == tenant.id, User.email == normalized_email))
        user_exists = user_exists.scalar_one_or_none()
        if user_exists:
            raise EmailAlreadyExistsError()

        user = User(
            email=normalized_email,
            tenant_id=tenant.id,
            hashed_password=hash_password(password),
            is_verified=False,
            is_active=True
        )

        db.add(user)
        await db.flush()
        for role in await UserService._ensure_roles(db, tenant.id, roles_names or [DEFAULT_ROLE]):
            db.add(UserRole(user_id=user.id, role_id=role.id))

        await db.commit()
        await UserService._send_verification_email(user)
        logger.info("User Registered", extra={"user_id": str(user.id), "tenant": tenant_slug})
        return user

    @staticmethod
    async def _send_verification_email(user: User) -> None:
        try:
            token = str(uuid.uuid4())
            await SingleUseTokenService.create(
                "emailverify", str(user.id), token, ttl=EMAIL_VERIFY_TTL_SECONDS
            )
            await run_in_threadpool(
                send_email_task.delay,
                to=user.email,
                subject="Verify your Email",
                body=f"Click to verify: {settings.BASE_URL}/api/v1/auth/email/verify?token={token}",
                purpose="register",
            )
        except Exception:
            logger.exception(
                "verification_email_enqueue_failed", extra={"user_id": str(user.id)}
            )

    @staticmethod
    async def resend_verification(email: str, tenant_slug: str, db: AsyncSession) -> None:
        normalized_email = email.strip().lower()
        tenant_result = await db.execute(
            select(Tenant).where(Tenant.slug == tenant_slug.strip())
        )
        tenant = tenant_result.scalar_one_or_none()
        if tenant is None:
            return

        user_result = await db.execute(
            select(User).where(
                User.email == normalized_email,
                User.tenant_id == tenant.id,
            )
        )
        user = user_result.scalar_one_or_none()
        if user is not None and not user.is_verified:
            await UserService._send_verification_email(user)

    @staticmethod
    async def verify_email(db:AsyncSession, token:str) -> None:

        user_id = await SingleUseTokenService.consume("emailverify", token)
        if not user_id:
            raise InvalidOrExpiredTokenError()

        result = await db.execute(select(User).where(User.id == uuid.UUID(user_id)))
        user = result.scalar_one_or_none()
        if not user:
            raise UserNotFoundError()

        user.is_verified = True
        await db.commit()
        logger.info("email_verified", extra={"user_id": user_id})

    @staticmethod
    async def change_password(db: AsyncSession, user:User, current_password:str, new_password:str) -> None:

        if user.hashed_password is None or not verify_password(current_password, user.hashed_password):
            raise InvalidCurrentPasswordError()

        tenant = await db.get(Tenant, user.tenant_id)
        if tenant is None:
            raise TenantNotFoundError()
        validate_password(new_password, tenant.config)

        user.hashed_password = hash_password(new_password)
        user.must_reset = False
        await AuthService.revoke_all_sessions(db=db, user_id=str(user.id))
        await db.commit()
        logger.info("password_changed", extra={"user_id": str(user.id)})

    @staticmethod
    async def _ensure_roles(db: AsyncSession, tenant_id: uuid.UUID, names: list[str]) -> list[Role]:
        """Validate role names and return Role rows for the tenant, creating missing ones."""
        names = list(dict.fromkeys(n.strip().lower() for n in names))
        invalid = [n for n in names if n not in ALLOWED_ROLES]
        if invalid:
            raise InvalidRoleError(f"Invalid roles: {', '.join(invalid)}")

        found = await db.execute(select(Role).where(Role.tenant_id == tenant_id, Role.name.in_(names)))
        by_name = {r.name: r for r in found.scalars().all()}
        for name in names:
            if name not in by_name:
                role = Role(tenant_id=tenant_id, name=name)
                db.add(role)
                by_name[name] = role
        await db.flush()
        return [by_name[n] for n in names]

    @staticmethod
    async def assign_roles(
        db: AsyncSession,
        user_id: uuid.UUID,
        role_names: list[str],
        tenant_id: uuid.UUID | None = None,
    ) -> User:
        """Replace a user's roles. If tenant_id is given the user must belong to it."""
        if tenant_id is not None:
            await db.execute(
                select(Tenant.id).where(Tenant.id == tenant_id).with_for_update()
            )

        user_result = await db.execute(
            select(User)
            .options(selectinload(User.user_roles).selectinload(UserRole.role))
            .where(User.id == user_id)
        )
        user = user_result.scalar_one_or_none()
        if not user or (tenant_id is not None and user.tenant_id != tenant_id):
            raise UserNotFoundError()

        roles = await UserService._ensure_roles(db, user.tenant_id, role_names)
        previous_roles = set(user.roles)
        assigned_roles = {role.name for role in roles}
        if user.is_active and "admin" in previous_roles and "admin" not in assigned_roles:
            active_admins = await db.execute(
                select(func.count(User.id))
                .select_from(User)
                .join(UserRole, UserRole.user_id == User.id)
                .join(Role, Role.id == UserRole.role_id)
                .where(
                    User.tenant_id == user.tenant_id,
                    User.is_active.is_(True),
                    Role.name == "admin",
                )
            )
            if active_admins.scalar_one() <= 1:
                raise LastActiveAdminError("Cannot remove the last active tenant admin")

        await db.execute(delete(UserRole).where(UserRole.user_id == user.id))
        for role in roles:
            db.add(UserRole(user_id=user.id, role_id=role.id))
        if previous_roles != assigned_roles:
            await AuthService.revoke_all_sessions(db=db, user_id=user.id)
        await db.commit()
        logger.info("roles_assigned", extra={"user_id": str(user.id), "roles": sorted(assigned_roles)})
        return user

    @staticmethod
    async def send_password_reset(user: User) -> None:
        token = str(uuid.uuid4())
        await SingleUseTokenService.create("pwreset", str(user.id), token, ttl=PASSWORD_RESET_TTL_SECONDS)
        try:
            await run_in_threadpool(
                send_password_reset_email.delay,
                to=user.email,
                subject="Password Reset Request",
                body=f"Click to Reset Password: {settings.BASE_URL}/reset-password#token={token}",
            )
        except Exception:
            logger.exception(
                "password_reset_email_enqueue_failed", extra={"user_id": str(user.id)}
            )

    @staticmethod
    async def request_password_reset(
        db: AsyncSession,
        email: str,
        tenant_slug: str,
    ):

        normalized_email = email.strip().lower()
        tenant_result = await db.execute(
            select(Tenant).where(Tenant.slug == tenant_slug)
        )
        tenant = tenant_result.scalar_one_or_none()
        if not tenant:
            logger.warning("password_reset_unknown_tenant", extra={"tenant_slug": tenant_slug, "email": normalized_email})
            return None

        user_result = await db.execute(
            select(User).where(User.email == normalized_email, User.tenant_id == tenant.id)
            .options(selectinload(User.user_roles).selectinload(UserRole.role))
        )
        user = user_result.scalar_one_or_none()
        if not user:
            logger.warning("password_reset_unknown_user", extra={"tenant_slug": tenant_slug, "email": normalized_email})
            return None

        await UserService.send_password_reset(user)
        logger.info("request_password_reset", extra={"user_id": str(user.id)})
        return user

    @staticmethod
    async def confirm_password_request(db:AsyncSession, token:str, new_password:str):

        user_id = await SingleUseTokenService.get("pwreset", token)
        if not user_id:
            raise InvalidOrExpiredTokenError()

        result = await db.execute(select(User).where(User.id == uuid.UUID(user_id)))
        user = result.scalar_one_or_none()
        if not user:
            raise UserNotFoundError()

        tenant = await db.get(Tenant, user.tenant_id)
        if tenant is None:
            raise UserNotFoundError()
        validate_password(new_password, tenant.config)

        consumed_user_id = await SingleUseTokenService.consume("pwreset", token)
        if consumed_user_id != user_id:
            raise InvalidOrExpiredTokenError()

        user.hashed_password = hash_password(new_password)
        user.must_reset = False
        await AuthService.revoke_all_sessions(db=db, user_id=str(user.id))
        await db.commit()  

        logger.info("confirm_password_request", extra={"user_id": str(user.id)})
