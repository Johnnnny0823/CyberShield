from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.db import bind_tenant, get_db
from app.deps import Ctx, current_ctx, writer
from app.federation.coordinator import CATEGORIES, client_apply_feedback, run_round
from app.models import FederationRound, FederationSubmission, Tenant, now

router = APIRouter(prefix="/api/federation", tags=["federation"])

NOTICE = (
    "研究原型（模擬）：三個聚合節點與各企業 client 在同一主機執行，僅模擬信任邊界；"
    "總計數本身仍可能洩漏資訊；不具差分隱私；不等同 APT 偵測。"
)


class RoundIn(BaseModel):
    label: str = Field(default="demo round", max_length=200)
    window_days: int = Field(default=7, ge=1, le=90)
    k_min: int = Field(default=3, ge=2, le=100)


def round_dict(r: FederationRound, mine: bool | None = None) -> dict:
    return {
        "id": str(r.id),
        "label": r.label,
        "status": r.status,
        "window_start": r.window_start.isoformat(),
        "window_end": r.window_end.isoformat(),
        "participant_count": len(r.participants),
        "k_min": r.k_min,
        "nodes": r.nodes,
        "modulus": r.modulus,
        "bound": r.bound,
        "totals": r.totals,
        "alerts": r.alerts,
        "error": r.error,
        "data_origin": r.data_origin,
        "created_at": r.created_at.isoformat(),
        "my_tenant_participated": mine,
    }


@router.get("/rounds")
def list_rounds(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    mine = set(db.scalars(select(FederationSubmission.round_id).where(FederationSubmission.tenant_id == ctx.tenant_id)))
    rows = db.scalars(select(FederationRound).order_by(FederationRound.created_at.desc()).limit(50)).all()
    return {"notice": NOTICE, "categories": CATEGORIES, "rounds": [round_dict(r, r.id in mine) for r in rows]}


@router.post("/rounds", status_code=201)
def start_round(body: RoundIn, ctx: Ctx = Depends(writer("owner")), db: Session = Depends(get_db)):
    """Prototype convenience: an owner of a synthetic/demo tenant may run a round among synthetic/demo tenants."""
    me = db.get(Tenant, ctx.tenant_id)
    if me.data_origin not in ("synthetic", "demo"):
        raise HTTPException(403, "聯防原型僅限合成／示範租戶執行")
    tenant_ids = list(
        db.scalars(
            select(Tenant.id).where(Tenant.federation_opt_in.is_(True), Tenant.data_origin.in_(("synthetic", "demo")))
        ).all()
    )
    end = now()
    res = run_round(
        db,
        label=body.label,
        start=end - timedelta(days=body.window_days),
        end=end,
        k_min=body.k_min,
        tenant_ids=tenant_ids,
        feedback=False,  # never modify other tenants' findings from this request
    )
    bind_tenant(db, ctx.tenant_id)
    client_apply_feedback(db, ctx.tenant_id, res.round)
    bind_tenant(db, ctx.tenant_id)
    audit.record(
        db,
        "federation.round",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="federation_round",
        target_id=res.round.id,
        details={"status": res.round.status, "participants": len(tenant_ids)},
        ip=ctx.ip,
    )
    db.commit()
    return {
        **round_dict(res.round, ctx.tenant_id in tenant_ids),
        "timings_ms": res.timings_ms,
        "bytes_sent": res.bytes_sent,
        "notice": NOTICE,
    }
