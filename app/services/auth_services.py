import hashlib
import secrets
import uuid
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from sqlalchemy import select, update, func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.logging import logger
from app.core.redis import BlacklistTokenService, RateLimitService
from app.core.security import create_access_token, verify_password
from app.core.settings import settings
from app.core.exceptions import (
    AccountDeactivatedError,
    AccountLockedError,
    EmailNotVerifiedError,
    InvalidCredentialsError,
    InvalidTokenError,
    PasswordResetRequiredError,
    TokenExpiredError,
    TokenReuseDetectedError,
)
from app.models import RefreshToken, TokenFamily, Tenant, User, UserRole
from app.schemas import TokenResponse

class AuthService:

    @staticmethod
    async def revoke_all_sessions(db:AsyncSession, user_id: str | uuid.UUID) -> None:
        user_uuid = uuid.UUID(str(user_id))

        # Kill still-valid access tokens too: blacklist every live session id (sid)
        # for the lifetime of an access token, otherwise they survive up to 15 min.
        live = await db.execute(
            select(RefreshToken.family_id)
            .where(RefreshToken.user_id == user_uuid, RefreshToken.revoked_at.is_(None))
            .distinct()
        )
        sid_ttl = settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60
        for family_id in live.scalars().all():
            await BlacklistTokenService.add(str(family_id), sid_ttl, namespace="sid")

        await db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user_uuid, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=func.now())
        )
        await db.execute(
            update(User)
            .where(User.id == user_uuid)
            .values(revoked_after=datetime.now(timezone.utc).replace(microsecond=0))
        )
        logger.info("all_sessions_revoked", extra={"user_id": str(user_uuid)})

    @staticmethod
    async def login(
        db: AsyncSession,
        email: str,
        password: str,
        tenant_slug: str,
        ip_address: str,
        user_agent: str
    ) -> TokenResponse:

        normalized_email = email.strip().lower()
        login_key = f"{tenant_slug}:{normalized_email}:{ip_address}"
        allowed = await RateLimitService.check_and_increment("login_fail", login_key, 5, 900)
        if not allowed:
            logger.warning("login_locked", extra={"email": normalized_email, "tenant_slug": tenant_slug, "ip": ip_address})
            raise AccountLockedError("account_locked")

        dummy_hash = "$2b$12$KIXtCnPOLlRnXsOaJCDkAOlQEFTMv9MzBpA1lS1fWqR6YKcE3SiSO"
        tenant_result = await db.execute(
            select(Tenant).where(Tenant.slug == tenant_slug)
        )
        tenant = tenant_result.scalar_one_or_none()
        if not tenant:
            verify_password(password, dummy_hash)
            raise InvalidCredentialsError()


        user_result = await db.execute(
            select(User).where(User.email == normalized_email, User.tenant_id == tenant.id)
            .options(selectinload(User.user_roles).selectinload(UserRole.role))
        )
        user = user_result.scalar_one_or_none()

        candidate_hash = user.hashed_password if user and user.hashed_password else dummy_hash
        valid = verify_password(password, candidate_hash)

        if not user or not valid:
            logger.warning("login_failed", extra={"email": normalized_email, "tenant_slug": tenant_slug, "ip": ip_address})
            raise InvalidCredentialsError()

        await RateLimitService.reset("login_fail", login_key)

        if not user.is_verified:
            raise EmailNotVerifiedError()
        if not user.is_active:
            raise AccountDeactivatedError()
        if user.must_reset:
            raise PasswordResetRequiredError()

        family_id = str(uuid4())

        db.add(
            TokenFamily(family_id=family_id, user_id=user.id, status="active")
        )

        result = await AuthService._issue_token_pair(
            db, user, tenant.id, family_id, {"ip": ip_address, "user_agent": user_agent}
        )
        await db.commit()
        
        logger.info("login_success", extra={"user_id":str(user.id),"tenant_id":str(tenant.id),"ip":ip_address})

        return result

    @staticmethod
    async def refresh(
        db: AsyncSession,
        raw_refresh_token: str,
    ) -> TokenResponse:
        
        token_hash = hashlib.sha256(raw_refresh_token.encode()).hexdigest()

        result = await db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
            .with_for_update()
        )
        token_row = result.scalar_one_or_none()

        if not token_row:
            raise InvalidTokenError()

        family_result = await db.execute(
            select(TokenFamily).where(TokenFamily.family_id == token_row.family_id)
        )
        family = family_result.scalar_one_or_none()

        if not family or family.status == "compromised":
            raise InvalidTokenError()

        GRACE_SECONDS = 5
        now = datetime.now(timezone.utc)

        # explicitly revoked (logout / revoke / family already compromised)
        if token_row.revoked_at is not None:
            raise InvalidTokenError()

        if token_row.expires_at < now:
            raise TokenExpiredError()

        # atomic claim: exactly one concurrent request wins
        claimed = await db.execute(
            update(RefreshToken)
            .where(RefreshToken.id == token_row.id, RefreshToken.used_at.is_(None))
            .values(used_at=now)
            .returning(RefreshToken.id)
            .execution_options(synchronize_session=False)
        )
        if claimed.scalar_one_or_none() is None:
            # already used: allow only inside the grace window (concurrent tab)
            await db.refresh(token_row, ["used_at"])
            if token_row.used_at is None or (now - token_row.used_at).total_seconds() > GRACE_SECONDS:
                await db.execute(
                    update(TokenFamily)
                    .where(TokenFamily.family_id == token_row.family_id)
                    .values(status="compromised")
                )
                await db.execute(
                    update(RefreshToken)
                    .where(
                        RefreshToken.family_id == token_row.family_id,
                        RefreshToken.revoked_at.is_(None),
                    )
                    .values(revoked_at=func.now())
                )
                await db.commit()
                logger.warning("refresh_token_reuse_detected", extra={"family_id": str(token_row.family_id)})
                raise TokenReuseDetectedError()

        user_result = await db.execute(
            select(User)
            .where(User.id == token_row.user_id)
            .options(selectinload(User.user_roles).selectinload(UserRole.role))
        )
        user = user_result.scalar_one_or_none()
        if not user or not user.is_active:
            raise InvalidTokenError()

        result = await AuthService._issue_token_pair(
            db, user, token_row.tenant_id, token_row.family_id, token_row.device_info
        )

        await db.commit()
        
        logger.info("token_refreshed", extra={"user_id": str(user.id), "family_id": str(token_row.family_id)})

        return result


    @staticmethod
    async def logout(
        db:AsyncSession,
        user_id: str | uuid.UUID,
        raw_refresh_token:str,
        access_token_jti:str,
        access_token_sid: str | None,
        access_token_exp:datetime
    ) -> None:

        user_uuid = uuid.UUID(str(user_id))
        token_hash = hashlib.sha256(raw_refresh_token.encode()).hexdigest()
        token_result = await db.execute(
            select(RefreshToken)
            .where(
                RefreshToken.user_id == user_uuid,
                RefreshToken.token_hash == token_hash,
            )
            .with_for_update()
        )
        token_row = token_result.scalar_one_or_none()
        if token_row is not None:
            await db.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.user_id == user_uuid,
                    RefreshToken.family_id == token_row.family_id,
                    RefreshToken.revoked_at.is_(None),
                )
                .values(revoked_at=func.now())
            )

        ttl = int((access_token_exp - datetime.now(timezone.utc)).total_seconds())
        if ttl > 0:
            await BlacklistTokenService.add(access_token_jti, ttl)

        sid_ttl = settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60
        session_ids = {
            sid
            for sid in (
                access_token_sid,
                str(token_row.family_id) if token_row is not None else None,
            )
            if sid
        }
        for session_id in session_ids:
            await BlacklistTokenService.add(session_id, sid_ttl, namespace="sid")

        await db.commit()
        logger.info("logout", extra={"jti": access_token_jti, "sid": access_token_sid})


    @staticmethod
    async def logout_all(
        db: AsyncSession,
        user_id: str | uuid.UUID,
        access_token_jti: str,
        access_token_sid: str | None,
        access_token_exp: datetime,
    ) -> None:

        await AuthService.revoke_all_sessions(db, user_id)

        ttl = int((access_token_exp - datetime.now(timezone.utc)).total_seconds())
        if ttl > 0:
            await BlacklistTokenService.add(access_token_jti, ttl)
            if access_token_sid:
                await BlacklistTokenService.add(access_token_sid, ttl, namespace="sid")

        await db.commit()
        logger.info("logout_all", extra={"user_id": str(user_id), "jti": access_token_jti, "sid": access_token_sid})

        
    @staticmethod
    async def _issue_token_pair(
        db: AsyncSession,
        user: User,
        tenant_id: str,
        family_id: str,
        device_info: dict,
    ) -> TokenResponse:
        roles = user.roles
        jti = str(uuid4())
        access_token = create_access_token(
            subject=str(user.id),
            tenant_id=str(tenant_id),
            roles=roles,
            jti=jti,
            sid=str(family_id),
        )

        raw_refresh = secrets.token_hex(32)
        token_hash = hashlib.sha256(raw_refresh.encode()).hexdigest()
        expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

        db.add(RefreshToken(
            user_id=user.id,
            tenant_id=tenant_id,
            token_hash=token_hash,
            family_id=family_id,
            device_info=device_info,
            expires_at=expires_at,
        ))

        return TokenResponse(access_token=access_token, refresh_token=raw_refresh)
    