from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.deps import ROLE_RANK, Ctx, require_role, writer
from app.models import Membership, User
from app.security import hash_password

router = APIRouter(prefix="/api/users", tags=["users"])


class MemberIn(BaseModel):
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    display_name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=12, max_length=1000)
    role: Literal["admin", "analyst", "viewer"]


@router.get("")
def list_members(ctx: Ctx = Depends(require_role("admin")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(User.id, User.email, User.display_name, Membership.role, User.is_active)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.tenant_id == ctx.tenant_id)
        .order_by(User.email)
    ).all()
    return [
        {"id": str(r.id), "email": r.email, "display_name": r.display_name, "role": r.role, "is_active": r.is_active}
        for r in rows
    ]


@router.post("", status_code=201)
def add_member(body: MemberIn, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    if ROLE_RANK[body.role] > ROLE_RANK[ctx.role]:
        raise HTTPException(403, "不可授予高於自己的角色")
    email = body.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(email=email, display_name=body.display_name, password_hash=hash_password(body.password))
        db.add(user)
        db.flush()
    elif db.scalar(select(Membership).where(Membership.user_id == user.id, Membership.tenant_id == ctx.tenant_id)):
        raise HTTPException(409, "此使用者已是成員")
    db.add(Membership(user_id=user.id, tenant_id=ctx.tenant_id, role=body.role))
    audit.record(
        db,
        "member.add",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="user",
        target_id=user.id,
        details={"role": body.role},
        ip=ctx.ip,
    )
    db.commit()
    return {"id": str(user.id), "email": user.email, "role": body.role}
