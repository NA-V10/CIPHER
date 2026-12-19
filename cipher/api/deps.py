"""FastAPI dependencies: container access, authentication, permission checks."""
from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, Request

from cipher.core.errors import AccessDenied
from cipher.security.auth import Principal
from cipher.services.container import Container


def container(request: Request) -> Container:
    return request.app.state.container


def principal(request: Request, c: Container = Depends(container)) -> Principal:
    key = request.headers.get("x-api-key")
    if not key:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            key = auth[7:].strip()
    try:
        p = c.auth.authenticate(key)
    except Exception:
        c.metrics.inc("cipher_auth_failures_total")
        raise
    request.state.principal = p
    return p


def require(permission: str) -> Callable[..., Principal]:
    def dep(request: Request, p: Principal = Depends(principal), c: Container = Depends(container)) -> Principal:
        if permission not in p.permissions:
            c.audit.security_event("permission_denied", "medium", p.tenant_id, p.audit_id, permission=permission,
                                   path=request.url.path)
            raise AccessDenied(f"missing permission '{permission}'")
        return p
    return dep
