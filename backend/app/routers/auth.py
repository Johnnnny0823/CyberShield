from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, mfa
from app.config import get_settings
from app.db import bind_tenant, get_db
from app.deps import CSRF_COOKIE, SESSION_COOKIE, Ctx, csrf_protect, current_ctx
from app.models import AuthSession, LoginAttempt, Membership, MfaChallenge, Tenant, User, now
from app.security import burn_password_check, new_token, sha256_hex, verify_password

MFA_CHALLENGE_MINUTES = 5
MFA_CHALLENGE_ATTEMPTS = 5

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
        "user": {
            "id": str(ctx.user.id),
            "email": ctx.user.email,
            "display_name": ctx.user.display_name,
            "mfa_enabled": bool(ctx.user.mfa_enabled),
        },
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


def _throttled(db: Session, email_hash: str, ip_hash: str) -> bool:
    s = get_settings()
    window_start = now() - timedelta(minutes=s.login_window_minutes)

    def failures(cond) -> int:
        return db.scalar(
            select(func.count())
            .select_from(LoginAttempt)
            .where(cond, LoginAttempt.success.is_(False), LoginAttempt.ts >= window_start)
        )

    if failures(LoginAttempt.email_hash == email_hash) >= s.login_max_failures:
        return True
    return bool(ip_hash) and failures(LoginAttempt.ip_hash == ip_hash) >= s.login_ip_max_failures


def _client(request: Request) -> tuple[str | None, str]:
    ip = request.client.host if request.client else None
    return ip, (sha256_hex(ip) if ip else "")


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    email_hash = sha256_hex(email)
    ip, ip_hash = _client(request)
    if _throttled(db, email_hash, ip_hash):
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
    if not ok or membership is None:
        db.add(LoginAttempt(email_hash=email_hash, ip_hash=ip_hash, success=False))
        audit.record(
            db, "auth.login_failed", tenant_id=None, actor_user_id=None, details={"email_sha256": email_hash}, ip=ip
        )
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "帳號或密碼錯誤")

    if user.password_requires_mfa and not user.mfa_enabled:
        # A short (8-14) password is only valid together with two-step verification, which has since been removed.
        bind_tenant(db, membership.tenant_id)  # RLS: the audit entry belongs to this tenant
        audit.record(
            db, "auth.login_blocked_short_password", tenant_id=membership.tenant_id, actor_user_id=user.id, ip=ip
        )
        db.commit()
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "你的密碼少於 15 個字元，且兩步驟驗證已被重設，請向管理者索取「重設密碼連結」後設定新密碼",
        )

    if user.mfa_enabled:
        # Password is right; a session is only issued after the second step (ADR-033).
        if not mfa.configured():
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "兩步驟驗證尚未在伺服器設定，請聯絡系統管理者")
        token = new_token()
        db.add(
            MfaChallenge(
                token_hash=sha256_hex(token),
                user_id=user.id,
                tenant_id=membership.tenant_id,
                expires_at=now() + timedelta(minutes=MFA_CHALLENGE_MINUTES),
            )
        )
        db.commit()
        return {"ok": False, "mfa_required": True, "challenge": token}

    db.add(LoginAttempt(email_hash=email_hash, ip_hash=ip_hash, success=True))
    bind_tenant(db, membership.tenant_id)
    _issue_session(db, response, user, membership.tenant_id)
    audit.record(db, "auth.login", tenant_id=membership.tenant_id, actor_user_id=user.id, ip=ip)
    db.commit()
    return {"ok": True}


class MfaLoginIn(BaseModel):
    challenge: str = Field(min_length=20, max_length=100)
    code: str = Field(min_length=6, max_length=20)


@router.post("/mfa/verify")
def mfa_login(body: MfaLoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    """Second login step: a 6-digit authenticator code or a one-time recovery code."""
    ip, ip_hash = _client(request)
    ch = db.scalar(select(MfaChallenge).where(MfaChallenge.token_hash == sha256_hex(body.challenge)))
    if ch is None or ch.expires_at <= now() or ch.attempts >= MFA_CHALLENGE_ATTEMPTS:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "驗證已逾時或失敗次數過多，請重新登入")
    bind_tenant(db, ch.tenant_id)  # audit entries for this attempt belong to the challenge's tenant (RLS)
    user = db.get(User, ch.user_id)
    email_hash = sha256_hex(user.email)
    if _throttled(db, email_hash, ip_hash):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "登入失敗次數過多，請稍後再試")

    method = None
    secret = mfa.decrypt_secret(user.mfa_secret_enc, str(user.id))
    step = mfa.verify_totp(secret, body.code, user.mfa_last_step)
    if step is not None:
        user.mfa_last_step, method = step, "totp"
    else:
        remaining = mfa.use_recovery(list(user.mfa_recovery_hashes or []), body.code)
        if remaining is not None:
            user.mfa_recovery_hashes, method = remaining, "recovery_code"
    if method is None:
        ch.attempts += 1
        db.add(LoginAttempt(email_hash=email_hash, ip_hash=ip_hash, success=False))
        audit.record(db, "auth.mfa_failed", tenant_id=ch.tenant_id, actor_user_id=user.id, ip=ip)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "驗證碼錯誤")

    db.delete(ch)
    db.add(LoginAttempt(email_hash=email_hash, ip_hash=ip_hash, success=True))
    bind_tenant(db, ch.tenant_id)
    _issue_session(db, response, user, ch.tenant_id)
    details = {"mfa": method}
    if method == "recovery_code":
        details["recovery_codes_left"] = len(user.mfa_recovery_hashes)
    audit.record(db, "auth.login", tenant_id=ch.tenant_id, actor_user_id=user.id, details=details, ip=ip)
    db.commit()
    return {"ok": True, "recovery_codes_left": len(user.mfa_recovery_hashes or [])}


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
