from __future__ import annotations

import functools
import inspect
from typing import Any, Callable

from fastapi.concurrency import run_in_threadpool
from starlette.requests import Request

from rapidauth.exceptions import PermissionDeniedError, TokenInvalidError


def _protect(func: Callable, roles: tuple = (), permissions: tuple = ()) -> Callable:
    signature = inspect.signature(func, eval_str=True)
    # FastAPI only sees parameters it supplies. The user comes from middleware.
    public = signature.replace(parameters=[p for p in signature.parameters.values()
                                            if p.name != "user"])
    if not any(p.annotation is Request for p in public.parameters.values()):
        raise TypeError("Auth decorators require a request: Request parameter")

    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        supplied = public.bind(*args, **kwargs)
        request = next((v for v in supplied.arguments.values() if isinstance(v, Request)), None)
        user = getattr(request.state, "user", None) if request else None
        if user is None or not getattr(user, "is_authenticated", False):
            raise TokenInvalidError()
        for role in roles:
            if role not in (getattr(user, "roles", None) or []):
                raise PermissionDeniedError(f"Role '{role}' required")
        for permission in permissions:
            if permission not in (getattr(user, "permissions", None) or []):
                raise PermissionDeniedError(f"Permission '{permission}' required")
        bound = signature.bind_partial()
        bound.arguments.update(supplied.arguments)
        if "user" in signature.parameters:
            bound.arguments["user"] = user
        if inspect.iscoroutinefunction(func):
            return await func(*bound.args, **bound.kwargs)
        return await run_in_threadpool(func, *bound.args, **bound.kwargs)

    wrapper.__signature__ = public
    return wrapper


def login_required(func: Callable) -> Callable:
    """Inject middleware's user into async def profile(user, request: Request)."""
    return _protect(func)


def role_required(*roles: str) -> Callable:
    """Require all roles on a route with a request: Request parameter."""
    return lambda func: _protect(func, roles=roles)


def permission_required(*permissions: str) -> Callable:
    """Require all permissions on a route with a request: Request parameter."""
    return lambda func: _protect(func, permissions=permissions)
