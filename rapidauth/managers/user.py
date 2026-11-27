from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from rapidauth.backends.base import BaseAdapter
from rapidauth.config.settings import RapidAuthSettings
from rapidauth.exceptions import (
    AccountInactiveError,
    EmailNotVerifiedError,
    InvalidCredentialsError,
    UserAlreadyExistsError,
    UserNotFoundError,
    TokenInvalidError,
)
from rapidauth.hashing.handler import HashingHandler
from rapidauth.jwt.handler import JWTHandler
from rapidauth.jwt.store import InMemoryTokenStore
from rapidauth.utils.helpers import generate_token, hash_token


class UserManager:
    """
    High-level auth manager — orchestrates all auth operations.

    All methods are ORM-agnostic; they delegate DB access to the adapter.
    """

    def __init__(
        self,
        adapter: BaseAdapter,
        settings: RapidAuthSettings,
        jwt: JWTHandler,
        hasher: HashingHandler,
        token_store: Optional[Any] = None,
    ) -> None:
        self._db = adapter
        self._cfg = settings
        self._jwt = jwt
        self._hasher = hasher
        self._token_store = token_store if token_store is not None else InMemoryTokenStore()
        for method in ("save", "get", "delete", "consume", "revoke_all_for_user"):
            if not callable(getattr(self._token_store, method, None)):
                raise TypeError(f"token_store must implement {method}(); consume must be atomic")

    # ── Field helpers ────────────────────────────────────────────────────────

    def _f(self, user: Any, field_key: str) -> Any:
        field_name = getattr(self._cfg, field_key)
        return getattr(user, field_name, None)

    def get_id(self, user: Any) -> Any:
        return self._f(user, "id_field")

    def get_username(self, user: Any) -> str:
        return self._f(user, "username_field")

    def get_email(self, user: Any) -> str:
        return self._f(user, "email_field")

    def get_password(self, user: Any) -> str:
        return self._f(user, "password_field")

    def is_active(self, user: Any) -> bool:
        val = self._f(user, "is_active_field")
        return val if val is not None else True

    def is_verified(self, user: Any) -> bool:
        val = self._f(user, "is_verified_field")
        return val if val is not None else True

    def get_roles(self, user: Any) -> list:
        val = self._f(user, "roles_field")
        return val if val is not None else []

    def get_permissions(self, user: Any) -> list:
        val = self._f(user, "permissions_field")
        return val if val is not None else []

    # ── Core CRUD ────────────────────────────────────────────────────────────

    async def get_by_username(self, username: str, **kw: Any) -> Optional[Any]:
        return await self._db.get_by_field(self._cfg.username_field, username, **kw)

    async def get_by_email(self, email: str, **kw: Any) -> Optional[Any]:
        return await self._db.get_by_field(self._cfg.email_field, email, **kw)

    async def get_by_id(self, user_id: Any, **kw: Any) -> Optional[Any]:
        return await self._db.get_by_id(user_id, **kw)

    async def create_user(
        self,
        username: str,
        email: str,
        password: str,
        extra: Optional[Dict[str, Any]] = None,
        **kw: Any,
    ) -> Any:
        """Create a user after checking uniqueness and hashing the password."""
        if await self.get_by_username(username, **kw):
            raise UserAlreadyExistsError("Username")
        if await self.get_by_email(email, **kw):
            raise UserAlreadyExistsError("Email")

        data: Dict[str, Any] = {
            self._cfg.username_field: username,
            self._cfg.email_field: email,
            self._cfg.password_field: self._hasher.hash(password),
            self._cfg.is_active_field: True,
            self._cfg.is_verified_field: not self._cfg.email_verification_required,
        }
        if extra:
            data.update(extra)

        return await self._db.create(data, **kw)

    # ── Authentication ───────────────────────────────────────────────────────

    async def authenticate(
        self,
        username_or_email: str,
        password: str,
        **kw: Any,
    ) -> Any:
        """
        Authenticate by username OR email.
        Raises InvalidCredentialsError, AccountInactiveError, EmailNotVerifiedError.
        """
        user = await self.get_by_username(username_or_email, **kw)
        if user is None:
            user = await self.get_by_email(username_or_email, **kw)
        if user is None:
            # Perform a dummy verify to defeat timing attacks
            self._hasher.verify("dummy", "$2b$12$dummyhashpadding..............")
            raise InvalidCredentialsError()

        if not self._hasher.verify(password, self.get_password(user)):
            raise InvalidCredentialsError()

        self.validate_user(user)
        return user

    def validate_user(self, user: Any) -> None:
        """Apply account policy on every authenticated entry point."""
        if not self.is_active(user):
            raise AccountInactiveError()
        if self._cfg.email_verification_required and not self.is_verified(user):
            raise EmailNotVerifiedError()

    def _password_stamp(self, user: Any) -> str:
        # A password change also invalidates tokens issued by an in-flight request.
        return hmac.new(self._cfg.jwt_secret.encode(),
                        str(self.get_password(user)).encode(), hashlib.sha256).hexdigest()

    async def _token_user(self, payload: Dict[str, Any], **kw: Any) -> Any:
        sub, sid = payload.get("sub"), payload.get("sid")
        if not isinstance(sub, str) or not isinstance(sid, str):
            raise TokenInvalidError()
        session = await self._token_store.get(f"session:{sid}")
        if session is None or session["user_id"] != sub:
            raise TokenInvalidError()
        user = await self.get_by_id(sub, **kw)
        if user is None:
            raise UserNotFoundError()
        stamp = payload.get("pwd")
        if not isinstance(stamp, str) or not hmac.compare_digest(stamp, self._password_stamp(user)):
            raise TokenInvalidError()
        self.validate_user(user)
        return user

    async def get_current_user(self, token: str, **kw: Any) -> Any:
        return await self._token_user(self._jwt.decode_access(token), **kw)

    async def revoke_token(self, token: str) -> None:
        """Revoke the token's whole login session, including rotated refresh tokens."""
        from rapidauth.exceptions import AuthException
        try:
            payload = self._jwt.decode(token)
        except AuthException:
            return
        if isinstance(payload.get("sid"), str):
            await self._token_store.delete(f"session:{payload['sid']}")

    # ── Token pair ───────────────────────────────────────────────────────────

    def _build_token_payload(self, user: Any) -> Dict[str, Any]:
        return {
            "sub": str(self.get_id(user)),
            "username": self.get_username(user),
            "pwd": self._password_stamp(user),
        }

    async def create_token_pair(self, user: Any, *, session_id: Optional[str] = None) -> Tuple[str, str]:
        """Return (access_token, refresh_token) and persist the refresh token."""
        self.validate_user(user)
        payload = self._build_token_payload(user)
        if session_id is None:
            session_id = generate_token(32)
            await self._token_store.save(
                f"session:{session_id}", str(self.get_id(user)),
                datetime.now(timezone.utc) + timedelta(seconds=max(
                    self._cfg.access_token_expire, self._cfg.refresh_token_expire)),
            )
        # Rotation keeps the session id and never recreates a revoked session.
        payload["sid"] = session_id
        access = self._jwt.create_access_token(payload)
        refresh = self._jwt.create_refresh_token(payload)

        # Persist refresh token hash
        rt_hash = f"refresh:{hash_token(refresh)}"
        expires_at = datetime.now(timezone.utc) + timedelta(
            seconds=self._cfg.refresh_token_expire
        )
        await self._token_store.save(rt_hash, str(self.get_id(user)), expires_at)

        return access, refresh

    async def refresh_tokens(self, refresh_token: str, **kw: Any) -> Tuple[str, str]:
        """Rotate refresh token — old token is revoked, new pair issued."""
        payload = self._jwt.decode_refresh(refresh_token)

        user = await self._token_user(payload, **kw)
        rt_hash = f"refresh:{hash_token(refresh_token)}"
        entry = await (self._token_store.consume(rt_hash) if self._cfg.enable_refresh_rotation
                       else self._token_store.get(rt_hash))
        if entry is None:
            raise InvalidCredentialsError("Refresh token is invalid or expired")

        if not self._cfg.enable_refresh_rotation:
            data = self._build_token_payload(user)
            data["sid"] = payload["sid"]
            return self._jwt.create_access_token(data), refresh_token
        return await self.create_token_pair(user, session_id=payload["sid"])

    async def revoke_all_tokens(self, user: Any) -> None:
        await self._token_store.revoke_all_for_user(str(self.get_id(user)))

    # ── Password helpers ─────────────────────────────────────────────────────

    def hash_password(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify_password(self, plain: str, hashed: str) -> bool:
        return self._hasher.verify(plain, hashed)

    async def change_password(self, user: Any, old_password: str, new_password: str, **kw: Any) -> Any:
        if not self._hasher.verify(old_password, self.get_password(user)):
            raise InvalidCredentialsError("Old password is incorrect")
        new_hash = self._hasher.hash(new_password)
        user = await self._db.update(user, {self._cfg.password_field: new_hash}, **kw)
        await self.revoke_all_tokens(user)
        return user

    # ── Email verification ───────────────────────────────────────────────────

    async def create_verification_token(self, user: Any) -> str:
        return await self._create_one_time_token("verify", user, 86400)

    async def verify_email_token(self, token: str, **kw: Any) -> Any:
        entry = await self._token_store.consume(f"verify:{hash_token(token)}")
        if not entry:
            raise InvalidCredentialsError("Invalid verification token")
        user = await self.get_by_id(entry["user_id"], **kw)
        if user is None:
            raise UserNotFoundError()

        await self._db.update(user, {self._cfg.is_verified_field: True}, **kw)
        return user

    # ── Password reset ───────────────────────────────────────────────────────

    async def create_reset_token(self, email: str, **kw: Any) -> Optional[str]:
        """Returns the raw token (or None if email not found)."""
        user = await self.get_by_email(email, **kw)
        if not user:
            return None
        return await self._create_one_time_token("reset", user, 3600)

    async def _create_one_time_token(self, purpose: str, user: Any, ttl: int) -> str:
        token = generate_token(32)
        await self._token_store.save(
            f"{purpose}:{hash_token(token)}", str(self.get_id(user)),
            datetime.now(timezone.utc) + timedelta(seconds=ttl),
        )
        return token

    async def confirm_reset(self, token: str, new_password: str, **kw: Any) -> Any:
        self._hasher.validate_password(new_password)
        entry = await self._token_store.consume(f"reset:{hash_token(token)}")
        if not entry:
            raise InvalidCredentialsError("Invalid password reset token")
        user = await self.get_by_id(entry["user_id"], **kw)
        if user is None:
            raise UserNotFoundError()

        new_hash = self._hasher.hash(new_password)
        await self._db.update(user, {self._cfg.password_field: new_hash}, **kw)
        await self.revoke_all_tokens(user)
        return user
