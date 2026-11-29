"""Members, invitations and admin-issued one-time links (ADR-033).

Administrators never set or see another person's password: they create a one-time link (invite: 24 h,
password reset: 1 h), send it through a channel they trust, and the person chooses their own password.
The link token is returned exactly once; only its SHA-256 is stored.
"""

import uuid
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.db import get_db
from app.deps import ROLE_RANK, Ctx, require_role, writer
from app.models import AccountToken, AuthSession, Membership, User, now
from app.security import new_token, sha256_hex

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("")
def list_members(ctx: Ctx = Depends(require_role("admin")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(
            User.id,
            User.email,
            User.display_name,
            Membership.role,
            User.is_active,
            User.mfa_enabled,
            User.password_changed_at,
        )  # fmt: skip
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.tenant_id == ctx.tenant_id)
        .order_by(User.email)
    ).all()
    return [
        {
            "id": str(r.id),
            "email": r.email,
            "display_name": r.display_name,
            "role": r.role,
            "is_active": r.is_active,
            "mfa_enabled": bool(r.mfa_enabled),
            "password_changed_at": r.password_changed_at.isoformat() if r.password_changed_at else None,
            "is_self": r.id == ctx.user.id,
        }
        for r in rows
    ]


class InviteIn(BaseModel):
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    role: Literal["admin", "analyst", "viewer"]


def _issue(
    db: Session, ctx: Ctx, kind: str, email: str, role: str | None, user_id, hours: int
) -> tuple[str, AccountToken]:
    token = new_token()
    tok = AccountToken(
        tenant_id=ctx.tenant_id, kind=kind, token_hash=sha256_hex(token), email=email, role=role, user_id=user_id,
        created_by=ctx.user.id, expires_at=now() + timedelta(hours=hours),
    )  # fmt: skip
    db.add(tok)
    db.flush()
    return token, tok


def _token_dict(t: AccountToken) -> dict:
    return {
        "id": str(t.id),
        "kind": t.kind,
        "email": t.email,
        "role": t.role,
        "created_at": t.created_at.isoformat(),
        "expires_at": t.expires_at.isoformat(),
    }


@router.post("/invitations", status_code=201)
def invite(body: InviteIn, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    if ROLE_RANK[body.role] > ROLE_RANK[ctx.role]:
        raise HTTPException(403, "不可授予高於自己的角色")
    email = body.email.strip().lower()
    member = db.scalar(
        select(Membership.id)
        .join(User, User.id == Membership.user_id)
        .where(User.email == email, Membership.tenant_id == ctx.tenant_id)
    )
    if member:
        raise HTTPException(409, "此電子郵件已是成員")
    # A new invitation for the same address replaces older pending ones.
    for old in db.scalars(
        select(AccountToken).where(
            AccountToken.kind == "invite",
            AccountToken.email == email,
            AccountToken.used_at.is_(None),
            AccountToken.revoked_at.is_(None),
        )  # fmt: skip
    ):
        old.revoked_at = now()
    token, tok = _issue(db, ctx, "invite", email, body.role, None, get_settings().invite_hours)
    audit.record(
        db, "member.invited", tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id, target_type="account_token",
        target_id=tok.id, details={"role": body.role, "email_sha256": sha256_hex(email)}, ip=ctx.ip,
    )  # fmt: skip
    db.commit()
    return {**_token_dict(tok), "token": token}


@router.get("/invitations")
def list_invitations(ctx: Ctx = Depends(require_role("admin")), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(AccountToken)
        .where(
            AccountToken.kind == "invite",
            AccountToken.used_at.is_(None),
            AccountToken.revoked_at.is_(None),
            AccountToken.expires_at > now(),
        )  # fmt: skip
        .order_by(AccountToken.created_at.desc())
    ).all()
    return [_token_dict(t) for t in rows]


@router.delete("/invitations/{token_id}")
def revoke_invitation(token_id: uuid.UUID, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    tok = db.get(AccountToken, token_id)
    if tok is None or tok.tenant_id != ctx.tenant_id or tok.used_at or tok.revoked_at:
        raise HTTPException(404, "找不到資源")
    tok.revoked_at = now()
    audit.record(db, "member.invite_revoked", tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id,
                 target_type="account_token", target_id=tok.id, ip=ctx.ip)  # fmt: skip
    db.commit()
    return {"ok": True}


def _member_for_admin_action(db: Session, ctx: Ctx, user_id: uuid.UUID) -> tuple[User, Membership]:
    m = db.scalar(select(Membership).where(Membership.user_id == user_id, Membership.tenant_id == ctx.tenant_id))
    if m is None:
        raise HTTPException(404, "找不到資源")
    if user_id == ctx.user.id:
        raise HTTPException(409, "請到「我的帳號」管理自己的密碼與兩步驟驗證")
    if ROLE_RANK[m.role] >= ROLE_RANK[ctx.role] and ctx.role != "owner":
        raise HTTPException(403, "不可對同級或更高角色的成員執行此操作")
    return db.get(User, user_id), m


@router.post("/{user_id}/reset-link", status_code=201)
def reset_link(user_id: uuid.UUID, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    user, _ = _member_for_admin_action(db, ctx, user_id)
    token, tok = _issue(db, ctx, "reset", user.email, None, user.id, get_settings().reset_hours)
    audit.record(db, "member.reset_link_issued", tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id,
                 target_type="user", target_id=user.id, ip=ctx.ip)  # fmt: skip
    db.commit()
    return {**_token_dict(tok), "token": token}


@router.post("/{user_id}/mfa-reset")
def mfa_reset(user_id: uuid.UUID, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    """For a member who lost their phone and recovery codes. They must set up two-step verification again."""
    user, _ = _member_for_admin_action(db, ctx, user_id)
    if not user.mfa_enabled:
        raise HTTPException(409, "此成員未啟用兩步驟驗證")
    user.mfa_enabled, user.mfa_secret_enc, user.mfa_last_step, user.mfa_recovery_hashes = False, None, None, []
    result: dict = {"ok": True, "reset_required": bool(user.password_requires_mfa)}
    if user.password_requires_mfa:
        # Their 8-14 character password is not allowed on its own: sign them out and hand the admin a reset link.
        db.execute(update(AuthSession).where(AuthSession.user_id == user.id).values(revoked_at=now()))
        token, tok = _issue(db, ctx, "reset", user.email, None, user.id, get_settings().reset_hours)
        result.update({**_token_dict(tok), "token": token})
    audit.record(db, "member.mfa_reset", tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id,
                 target_type="user", target_id=user.id, ip=ctx.ip)  # fmt: skip
    db.commit()
    return result
