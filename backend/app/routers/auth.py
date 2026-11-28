from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.db import bind_tenant, get_db
from app.deps import CSRF_COOKIE, SESSION_COOKIE, Ctx, csrf_protect, current_ctx
from app.models import AuthSession, LoginAttempt, Membership, Tenant, User, now
from app.security import burn_password_check, new_token, sha256_hex, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1000)


class SwitchIn(BaseModel):
    tenant_id: str


def _me(db: Session, ctx: Ctx) -> dict:
    tenants = db.execute(
        select(Tenant.id, Tenant.name, Membership.role, Tenant.data_origin)
        .join(Membership, Membership.tenant_id == Tenant.id)
        .where(Membership.user_id == ctx.user.id)
        .order_by(Tenant.name)
    ).all()
    current = next(t for t in tenants if t.id == ctx.tenant_id)
    return {
        "user": {"id": str(ctx.user.id), "email": ctx.user.email, "display_name": ctx.user.display_name},
        "tenant": {"id": str(current.id), "name": current.name, "data_origin": current.data_origin},
        "role": ctx.role,
        "tenants": [{"id": str(t.id), "name": t.name, "role": t.role} for t in tenants],
    }


def _issue_session(db: Session, response: Response, user: User, tenant_id) -> None:
    s = get_settings()
    token, csrf = new_token(), new_token()
    db.add(
        AuthSession(
            token_hash=sha256_hex(token),
            csrf_hash=sha256_hex(csrf),
            user_id=user.id,
            tenant_id=tenant_id,
            expires_at=now() + timedelta(hours=s.session_hours),
        )
    )
    max_age = s.session_hours * 3600
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, secure=s.cookie_secure, samesite="lax", max_age=max_age, path="/"
    )
    # Readable by JS on purpose (double-submit); useless without the HttpOnly session cookie.
    response.set_cookie(
        CSRF_COOKIE, csrf, httponly=False, secure=s.cookie_secure, samesite="lax", max_age=max_age, path="/"
    )


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    s = get_settings()
    email = body.email.strip().lower()
    email_hash = sha256_hex(email)
    window_start = now() - timedelta(minutes=s.login_window_minutes)
    failures = db.scalar(
        select(func.count())
        .select_from(LoginAttempt)
        .where(LoginAttempt.email_hash == email_hash, LoginAttempt.success.is_(False), LoginAttempt.ts >= window_start)
    )
    ip = request.client.host if request.client else None
    ip_hash = sha256_hex(ip) if ip else ""
    ip_failures = (
        db.scalar(
            select(func.count())
            .select_from(LoginAttempt)
            .where(LoginAttempt.ip_hash == ip_hash, LoginAttempt.success.is_(False), LoginAttempt.ts >= window_start)
        )
        if ip_hash
        else 0
    )
    if failures >= s.login_max_failures or ip_failures >= s.login_ip_max_failures:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "登入失敗次數過多，請稍後再試")

    user = db.scalar(select(User).where(User.email == email))
    ok = False
    if user is None:
        burn_password_check(body.password)
    else:
        ok = user.is_active and verify_password(user.password_hash, body.password)
    membership = (
        db.scalar(select(Membership).where(Membership.user_id == user.id).order_by(Membership.role))
        if ok and user
        else None
    )
    db.add(LoginAttempt(email_hash=email_hash, ip_hash=ip_hash, success=bool(ok and membership)))
    if not ok or membership is None:
        audit.record(
            db, "auth.login_failed", tenant_id=None, actor_user_id=None, details={"email_sha256": email_hash}, ip=ip
        )
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "帳號或密碼錯誤")

    bind_tenant(db, membership.tenant_id)
    _issue_session(db, response, user, membership.tenant_id)
    audit.record(db, "auth.login", tenant_id=membership.tenant_id, actor_user_id=user.id, ip=ip)
    db.commit()
    return {"ok": True}


@router.post("/logout")
def logout(response: Response, ctx: Ctx = Depends(csrf_protect), db: Session = Depends(get_db)):
    sess = db.get(AuthSession, ctx.session.id)
    sess.revoked_at = now()
    audit.record(db, "auth.logout", tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id, ip=ctx.ip)
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    return _me(db, ctx)


@router.post("/switch-tenant")
def switch_tenant(body: SwitchIn, response: Response, ctx: Ctx = Depends(csrf_protect), db: Session = Depends(get_db)):
    target = db.scalar(
        select(Membership).where(Membership.user_id == ctx.user.id, Membership.tenant_id == body.tenant_id)
    )
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "找不到資源")
    db.get(AuthSession, ctx.session.id).revoked_at = now()
    bind_tenant(db, target.tenant_id)
    _issue_session(db, response, ctx.user, target.tenant_id)
    audit.record(db, "auth.switch_tenant", tenant_id=target.tenant_id, actor_user_id=ctx.user.id, ip=ctx.ip)
    db.commit()
    return {"ok": True}
