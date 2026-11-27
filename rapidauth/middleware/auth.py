from __future__ import annotations

from typing import TYPE_CHECKING, Optional
import inspect
from contextlib import asynccontextmanager, contextmanager

from fastapi.concurrency import contextmanager_in_threadpool, run_in_threadpool
from rapidauth.exceptions import AuthException

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

if TYPE_CHECKING:
    from rapidauth.managers.user import UserManager
    from rapidauth.jwt.handler import JWTHandler


class _AnonymousUser:
    is_authenticated = False
    id = None
    username = "anonymous"


class AuthMiddleware(BaseHTTPMiddleware):
    """
    Starlette middleware that populates `request.state.user`.

    - On valid Bearer token → sets request.state.user to the DB user object.
    - On missing/invalid token → sets request.state.user to _AnonymousUser().
    - request.state.user.is_authenticated gives a clean bool check.
    """

    def __init__(self, app, jwt_handler: "JWTHandler", user_manager: "UserManager", get_db=None) -> None:
        super().__init__(app)
        self._jwt = jwt_handler
        self._mgr = user_manager
        self._get_db = get_db

    @asynccontextmanager
    async def _session(self):
        """Own the same generator lifecycle as FastAPI's get_db dependency."""
        factory = self._get_db
        if factory is None:
            yield {}
        elif inspect.isasyncgenfunction(factory):
            async with asynccontextmanager(factory)() as session:
                yield {"session": session}
        elif inspect.isgeneratorfunction(factory):
            async with contextmanager_in_threadpool(contextmanager(factory)()) as session:
                yield {"session": session}
        else:
            session = await factory() if inspect.iscoroutinefunction(factory) else await run_in_threadpool(factory)
            if hasattr(session, "__aenter__"):
                async with session as db:
                    yield {"session": db}
            elif hasattr(session, "__enter__"):
                async with contextmanager_in_threadpool(session) as db:
                    yield {"session": db}
            else:
                raise TypeError("Middleware get_db must yield a session or return a session context manager")

    async def dispatch(self, request: Request, call_next) -> Response:
        user = _AnonymousUser()

        token = self._extract_token(request)
        if token:
            async with self._session() as extra:
                try:
                    user = await self._mgr.get_current_user(token, **extra)
                    user.is_authenticated = True
                except AuthException:
                    pass  # Invalid credentials are anonymous; DB errors must surface.
                request.state.user = user
                return await call_next(request)

        request.state.user = user
        return await call_next(request)

    @staticmethod
    def _extract_token(request: Request) -> Optional[str]:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:]
        # Fallback: cookie-based access token
        return request.cookies.get("access_token")
