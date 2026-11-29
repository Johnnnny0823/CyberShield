"""Self-service account security and one-time links (ADR-033).

- /api/account/*        : the signed-in user changes their password and manages two-step verification.
- /api/account-links/*  : unauthenticated; accept an invitation or a password-reset link. The token is resolved
                          through the SECURITY DEFINER function resolve_account_token (migration 0007) and is
                          single-use; only its SHA-256 is stored.
"""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app import audit, mfa, passwords
from app.db import bind_tenant, get_db
from app.deps import Ctx, csrf_protect, current_ctx
from app.models import AccountToken, AuthSession, Membership, Tenant, User, now
from app.security import hash_password, sha256_hex, verify_password

router = APIRouter(tags=["account"])


def _policy_or_422(password: str, *context: str, with_mfa: bool = False) -> None:
    errors = passwords.check(password, context=context, with_mfa=with_mfa)
    if errors:
        raise HTTPException(422, " ".join(errors))


def _set_password(user: User, password: str) -> None:
    user.password_hash = hash_password(password)
    user.password_changed_at = now()
    user.password_requires_mfa = not passwords.single_factor_ok(password)


def _revoke_sessions(db: Session, user_id, keep_session_id=None) -> int:
    q = update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
    if keep_session_id is not None:
        q = q.where(AuthSession.id != keep_session_id)
    return db.execute(q.values(revoked_at=now())).rowcount


@router.get("/api/account/password-policy")
def password_policy():
    from app.config import get_settings

    return {
        "min_length": get_settings().password_min_length,
        "min_length_with_mfa": get_settings().password_min_length_with_mfa,
        "max_length": passwords.MAX_LENGTH,
        "rules": [
            "長度足夠就好，不要求大小寫、數字或符號的組合；啟用兩步驟驗證的帳號最短 8 字元，否則 15 字元",
            "可以用好記的長句子（含中文、空白）或密碼管理器產生的密碼，可直接貼上",
            "不能使用常見或外洩過的密碼、你的電子郵件或名稱",
            "不會定期強制更換；只有懷疑外洩時才需要更換",
        ],
        "source": "NIST SP 800-63B-4 §3.1.1.2",
    }


@router.post("/api/account/password-check")
def password_check(body: dict, ctx: Ctx = Depends(current_ctx)):
    """Live feedback while typing (no storage, no logging of the value)."""
    pw = body.get("password", "")
    if not isinstance(pw, str) or len(pw) > 1000:
        raise HTTPException(422, "invalid")
    return {
        "errors": passwords.check(
            pw, context=(ctx.user.email, ctx.user.display_name), with_mfa=bool(ctx.user.mfa_enabled)
        )
    }


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1000)
    new_password: str = Field(min_length=1, max_length=1000)


@router.post("/api/account/password")
def change_password(body: PasswordChangeIn, ctx: Ctx = Depends(csrf_protect), db: Session = Depends(get_db)):
    user = db.get(User, ctx.user.id)
    if not verify_password(user.password_hash, body.current_password):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "目前的密碼不正確")
    _policy_or_422(body.new_password, user.email, user.display_name, with_mfa=bool(user.mfa_enabled))
    if verify_password(user.password_hash, body.new_password):
        raise HTTPException(422, "新密碼不能與目前的密碼相同")
    _set_password(user, body.new_password)
    revoked = _revoke_sessions(db, user.id, keep_session_id=ctx.session.id)
    audit.record(
        db, "account.password_changed", tenant_id=ctx.tenant_id, actor_user_id=user.id,
        details={"other_sessions_revoked": revoked}, ip=ctx.ip,
    )  # fmt: skip
    db.commit()
    return {"ok": True, "other_sessions_revoked": revoked}


# ----------------------------------------------------------------------------- two-step verification
@router.get("/api/account/mfa")
def mfa_status(ctx: Ctx = Depends(current_ctx)):
    u = ctx.user
    return {
        "available": mfa.configured(),
        "enabled": bool(u.mfa_enabled),
        "recovery_codes_left": len(u.mfa_recovery_hashes or []) if u.mfa_enabled else 0,
        "recommended": ctx.at_least("admin"),
        "password_requires_mfa": bool(u.password_requires_mfa),
    }


class PasswordConfirmIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1000)


def _require_configured() -> None:
    if not mfa.configured():
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "伺服器尚未設定 CS_MFA_ENCRYPTION_KEY，無法使用兩步驟驗證"
        )


@router.post("/api/account/mfa/setup")
def mfa_setup(body: PasswordConfirmIn, ctx: Ctx = Depends(csrf_protect), db: Session = Depends(get_db)):
    """Step 1: re-enter the password, receive a new secret (QR code + text). Nothing changes until confirmed."""
    _require_configured()
    user = db.get(User, ctx.user.id)
    if not verify_password(user.password_hash, body.current_password):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "目前的密碼不正確")
    secret = mfa.new_secret()
    user.mfa_pending_secret_enc = mfa.encrypt_secret(secret, str(user.id))
    db.commit()
    uri = mfa.otpauth_uri(secret, user.email)
    return {"secret": mfa.b32(secret), "otpauth_uri": uri, "qr_svg": mfa.qr_svg(uri)}


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=20)


@router.post("/api/account/mfa/enable")
def mfa_enable(body: CodeIn, ctx: Ctx = Depends(csrf_protect), db: Session = Depends(get_db)):
    """Step 2: prove the app works with one code. Returns the recovery codes ONCE."""
    _require_configured()
    user = db.get(User, ctx.user.id)
    if not user.mfa_pending_secret_enc:
        raise HTTPException(status.HTTP_409_CONFLICT, "請先開始設定")
    secret = mfa.decrypt_secret(user.mfa_pending_secret_enc, str(user.id))
    step = mfa.verify_totp(secret, body.code, None)
    if step is None:
        raise HTTPException(422, "驗證碼不正確，請確認手機時間正確後再試")
    codes = mfa.new_recovery_codes()
    user.mfa_secret_enc, user.mfa_pending_secret_enc = user.mfa_pending_secret_enc, None
    user.mfa_enabled, user.mfa_last_step = True, step
    user.mfa_recovery_hashes = [mfa.hash_recovery(c) for c in codes]
    revoked = _revoke_sessions(db, user.id, keep_session_id=ctx.session.id)
    audit.record(db, "account.mfa_enabled", tenant_id=ctx.tenant_id, actor_user_id=user.id, ip=ctx.ip)
    db.commit()
    return {"ok": True, "recovery_codes": codes, "other_sessions_revoked": revoked}


class DisableIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1000)
    code: str = Field(min_length=6, max_length=20)
    # Required when the current password is shorter than the single-factor minimum (ADR-034).
    new_password: str | None = Field(default=None, max_length=1000)


def _check_second_factor(user: User, code: str) -> bool:
    secret = mfa.decrypt_secret(user.mfa_secret_enc, str(user.id))
    step = mfa.verify_totp(secret, code, user.mfa_last_step)
    if step is not None:
        user.mfa_last_step = step
        return True
    remaining = mfa.use_recovery(list(user.mfa_recovery_hashes or []), code)
    if remaining is not None:
        user.mfa_recovery_hashes = remaining
        return True
    return False


@router.post("/api/account/mfa/disable")
def mfa_disable(body: DisableIn, ctx: Ctx = Depends(csrf_protect), db: Session = Depends(get_db)):
    _require_configured()
    user = db.get(User, ctx.user.id)
    if not user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "尚未啟用兩步驟驗證")
    if not verify_password(user.password_hash, body.current_password):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "密碼或驗證碼不正確")
    needs_new = user.password_requires_mfa or not passwords.single_factor_ok(body.current_password)
    if needs_new:
        # Without two-step verification the password becomes the only factor: it must meet the 15-character rule.
        if not body.new_password:
            raise HTTPException(422, "你的密碼少於 15 個字元，停用兩步驟驗證前請同時設定一組至少 15 字元的新密碼")
        _policy_or_422(body.new_password, user.email, user.display_name, with_mfa=False)
    if not _check_second_factor(user, body.code):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "密碼或驗證碼不正確")
    if needs_new:
        _set_password(user, body.new_password)
        _revoke_sessions(db, user.id, keep_session_id=ctx.session.id)
    user.mfa_enabled, user.mfa_secret_enc, user.mfa_last_step, user.mfa_recovery_hashes = False, None, None, []
    audit.record(db, "account.mfa_disabled", tenant_id=ctx.tenant_id, actor_user_id=user.id, ip=ctx.ip)
    db.commit()
    return {"ok": True}


@router.post("/api/account/mfa/recovery-codes")
def mfa_new_recovery_codes(body: CodeIn, ctx: Ctx = Depends(csrf_protect), db: Session = Depends(get_db)):
    _require_configured()
    user = db.get(User, ctx.user.id)
    if not user.mfa_enabled or not _check_second_factor(user, body.code):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "驗證碼不正確")
    codes = mfa.new_recovery_codes()
    user.mfa_recovery_hashes = [mfa.hash_recovery(c) for c in codes]
    audit.record(db, "account.recovery_codes_regenerated", tenant_id=ctx.tenant_id, actor_user_id=user.id, ip=ctx.ip)
    db.commit()
    return {"recovery_codes": codes}


# ----------------------------------------------------------------------------- one-time links (unauthenticated)
def _resolve(db: Session, token: str):
    if not token or len(token) > 100:
        return None
    return db.execute(text("SELECT * FROM resolve_account_token(:h)"), {"h": sha256_hex(token)}).mappings().first()


class LinkIn(BaseModel):
    token: str = Field(min_length=20, max_length=100)


@router.post("/api/account-links/inspect")
def link_inspect(body: LinkIn, db: Session = Depends(get_db)):
    """What a link is for, so the page can show it before the user types anything. POST keeps the token out of URLs."""
    row = _resolve(db, body.token)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "連結無效、已使用或已過期，請向管理者索取新的連結")
    bind_tenant(db, row["token_tenant"])
    tenant = db.get(Tenant, row["token_tenant"])
    existing_user = db.scalar(select(User).where(User.email == row["token_email"]))
    existing = existing_user is not None
    is_reset = row["token_kind"] == "reset"  # noqa: S105 - link kind, not a secret
    with_mfa = is_reset and existing_user is not None and bool(existing_user.mfa_enabled)
    return {
        "min_length": passwords.min_length(with_mfa),
        "kind": row["token_kind"],
        "email": row["token_email"],
        "role": row["token_role"],
        "tenant_name": tenant.name,
        "expires_at": row["token_expires"].isoformat(),
        "existing_account": existing,
    }


class AcceptIn(BaseModel):
    token: str = Field(min_length=20, max_length=100)
    password: str = Field(min_length=1, max_length=1000)
    display_name: str | None = Field(default=None, max_length=200)


@router.post("/api/account-links/accept")
def link_accept(body: AcceptIn, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else None
    row = _resolve(db, body.token)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "連結無效、已使用或已過期，請向管理者索取新的連結")
    bind_tenant(db, row["token_tenant"])
    tok = db.get(AccountToken, row["token_id"])
    email = row["token_email"]
    user = db.scalar(select(User).where(User.email == email))

    if row["token_kind"] == "invite":  # noqa: S105 - link kind, not a secret
        if user is None:
            _policy_or_422(body.password, email, body.display_name or "")
            user = User(
                email=email,
                display_name=(body.display_name or email.split("@")[0]).strip()[:200],
                password_hash=hash_password(body.password),
                password_changed_at=now(),
                password_requires_mfa=False,  # new accounts have no two-step verification yet: 15+ enforced above
            )
            db.add(user)
            db.flush()
        elif not verify_password(user.password_hash, body.password):
            # Existing account (e.g. member of another company): joining needs that account's own password,
            # so nobody can attach someone else's account to their company.
            raise HTTPException(status.HTTP_403_FORBIDDEN, "這個電子郵件已有帳號，請輸入該帳號現有的密碼")
        if not db.scalar(
            select(Membership).where(Membership.user_id == user.id, Membership.tenant_id == tok.tenant_id)
        ):
            db.add(Membership(user_id=user.id, tenant_id=tok.tenant_id, role=row["token_role"]))
        action = "member.joined"
    else:  # reset
        if user is None or user.id != row["token_user"]:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "連結無效、已使用或已過期，請向管理者索取新的連結")
        _policy_or_422(body.password, email, user.display_name, with_mfa=bool(user.mfa_enabled))
        _set_password(user, body.password)
        _revoke_sessions(db, user.id)
        action = "account.password_reset"

    tok.used_at = now()
    audit.record(
        db, action, tenant_id=tok.tenant_id, actor_user_id=user.id, target_type="user", target_id=user.id,
        details={"via": "one_time_link", "role": row["token_role"]}, ip=ip,
    )  # fmt: skip
    db.commit()
    return {"ok": True, "email": email}
