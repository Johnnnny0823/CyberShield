"""Request dependencies: authentication, tenant context, RBAC, CSRF (ADR-003, ADR-004)."""

import hmac
import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import bind_tenant, get_db
from app.models import AuthSession, Membership, User, now
from app.security import sha256_hex

SESSION_COOKIE = "cs_session"
CSRF_COOKIE = "cs_csrf"
CSRF_HEADER = "x-csrf-token"

ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2, "owner": 3}


@dataclass(frozen=True)
class Ctx:
    """Authenticated request context. Every tenant query must use ctx.tenant_id."""

    user: User
    tenant_id: uuid.UUID
    role: str
    session: AuthSession
    ip: str | None

    def at_least(self, role: str) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[role]


def _unauthorized() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "未登入或登入已逾期")


def current_ctx(request: Request, db: Session = Depends(get_db)) -> Ctx:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise _unauthorized()
    sess = db.scalar(select(AuthSession).where(AuthSession.token_hash == sha256_hex(token)))
    if sess is None or sess.revoked_at is not None or sess.expires_at <= now():
        raise _unauthorized()
    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        raise _unauthorized()
    membership = db.scalar(
        select(Membership).where(Membership.user_id == user.id, Membership.tenant_id == sess.tenant_id)
    )
    if membership is None:
        raise _unauthorized()
    bind_tenant(db, sess.tenant_id)
    ctx = Ctx(
        user=user,
        tenant_id=sess.tenant_id,
        role=membership.role,
        session=sess,
        ip=request.client.host if request.client else None,
    )
    request.state.ctx = ctx
    return ctx


def require_role(role: str):
    def checker(ctx: Ctx = Depends(current_ctx)) -> Ctx:
        if not ctx.at_least(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "權限不足")
        return ctx

    return checker


def csrf_protect(request: Request, ctx: Ctx = Depends(current_ctx)) -> Ctx:
    """Double-submit token bound to the session (T2)."""
    header = request.headers.get(CSRF_HEADER, "")
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if (
        not header
        or not hmac.compare_digest(header, cookie)
        or not hmac.compare_digest(sha256_hex(header), ctx.session.csrf_hash)
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF 驗證失敗")
    return ctx


def writer(role: str = "analyst"):
    """Mutating endpoint guard: authenticated + CSRF + minimum role."""

    def checker(ctx: Ctx = Depends(csrf_protect)) -> Ctx:
        if not ctx.at_least(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "權限不足")
        return ctx

    return checker


def not_found() -> HTTPException:
    # Cross-tenant access deliberately returns 404, not 403 (no resource enumeration).
    return HTTPException(status.HTTP_404_NOT_FOUND, "找不到資源")
