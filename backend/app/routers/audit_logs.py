from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import anchor, verify_chain
from app.db import get_db
from app.deps import Ctx, require_role
from app.models import AuditLog, User

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])


@router.get("")
def list_audit(
    limit: int = Query(200, le=1000),
    action: str | None = None,
    ctx: Ctx = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    q = (
        select(AuditLog, User.display_name)
        .outerjoin(User, User.id == AuditLog.actor_user_id)
        .where(AuditLog.tenant_id == ctx.tenant_id)
    )
    if action:
        q = q.where(AuditLog.action.like(f"{action}%"))
    rows = db.execute(q.order_by(AuditLog.id.desc()).limit(limit)).all()
    ok, checked = verify_chain(db, ctx.tenant_id)
    head = anchor(db, ctx.tenant_id)
    return {
        "chain": {"valid": ok, "entries_checked": checked, "head_id": head["last_id"], "head_hash": head["entry_hash"]},
        "entries": [
            {
                "id": a.id,
                "action": a.action,
                "actor": name or "系統",
                "target_type": a.target_type,
                "target_id": a.target_id,
                "ts": a.ts.isoformat(),
                "details": a.details,
                "entry_hash": a.entry_hash[:16],
            }
            for a, name in rows
        ],
    }
