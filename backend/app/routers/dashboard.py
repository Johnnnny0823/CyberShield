from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import Ctx, current_ctx, writer
from app.models import Analysis, Asset, Decision, Event, Finding, ScanJob, User
from app.routers.findings import finding_brief

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])
ACTIVE = ("open", "needs_confirmation")


@router.get("")
def dashboard(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    t = ctx.tenant_id

    def grouped(col, *where):
        return {k: v for k, v in db.execute(select(col, func.count()).where(*where).group_by(col)).all()}

    by_status = grouped(Finding.status, Finding.tenant_id == t)
    by_sev = grouped(Finding.severity, Finding.tenant_id == t, Finding.status.in_(ACTIVE))
    by_module = grouped(Finding.source_module, Finding.tenant_id == t, Finding.status.in_(ACTIVE))
    by_origin = grouped(Finding.data_origin, Finding.tenant_id == t)
    top = db.scalars(
        select(Finding)
        .where(Finding.tenant_id == t, Finding.status.in_(ACTIVE))
        .order_by(Finding.rank_key.desc(), Finding.created_at.desc())
        .limit(10)
    ).all()
    decisions = db.execute(
        select(Decision, User.display_name, Finding.title)
        .join(User, User.id == Decision.decided_by)
        .outerjoin(Finding, Finding.id == Decision.finding_id)
        .where(Decision.tenant_id == t)
        .order_by(Decision.created_at.desc())
        .limit(10)
    ).all()
    assets_total = db.scalar(select(func.count()).select_from(Asset).where(Asset.tenant_id == t))
    assets_unauth = db.scalar(
        select(func.count()).select_from(Asset).where(Asset.tenant_id == t, Asset.authorized.is_(False))
    )
    return {
        "findings_by_status": by_status,
        "active_by_severity": by_sev,
        "active_by_module": by_module,
        "findings_by_data_origin": by_origin,
        "active_total": sum(by_sev.values()),
        "needs_confirmation": by_status.get("needs_confirmation", 0),
        "top_findings": [finding_brief(f) for f in top],
        "recent_decisions": [
            {
                "outcome": d.outcome,
                "recommendation": d.recommendation[:200],
                "decided_by": n,
                "finding_title": ft,
                "created_at": d.created_at.isoformat(),
            }
            for d, n, ft in decisions
        ],
        "assets": {"total": assets_total, "unauthorized": assets_unauth},
        "analyses_by_kind": grouped(Analysis.kind, Analysis.tenant_id == t),
        "scan_jobs_by_status": grouped(ScanJob.status, ScanJob.tenant_id == t),
        "open_events": db.scalar(
            select(func.count()).select_from(Event).where(Event.tenant_id == t, Event.status == "open")
        ),
    }


@router.get("/simple")
def dashboard_simple(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    """Simple mode: risks grouped and explained in plain Traditional Chinese (PRODUCT_USABILITY_REVIEW §2)."""
    from app.plain import simple_summary

    return simple_summary(db, ctx.tenant_id)


@router.post("/simple/groups/{key}/tasks", status_code=201)
def create_group_tasks(key: str, ctx: Ctx = Depends(writer()), db: Session = Depends(get_db)):
    """Simple mode: one click turns every open finding of a plain-language group into an improvement task."""
    from app import audit
    from app.models import RemediationTask
    from app.plain import ACTIVE as PLAIN_ACTIVE
    from app.plain import group_for
    from app.remediation import default_steps, method_for, priority_for

    rows = db.scalars(select(Finding).where(Finding.tenant_id == ctx.tenant_id, Finding.status.in_(PLAIN_ACTIVE))).all()
    have = set(db.scalars(select(RemediationTask.finding_id).where(RemediationTask.tenant_id == ctx.tenant_id)))
    created = 0
    for f in rows:
        if group_for(f.rule_id).key != key or f.id in have:
            continue
        m = method_for(f)
        db.add(RemediationTask(tenant_id=ctx.tenant_id, finding_id=f.id, priority=priority_for(f),
                               steps=default_steps(f, m), verification_method=m, created_by=ctx.user.id))  # fmt: skip
        created += 1
    audit.record(db, "task.create_group", tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id,
                 details={"group": key, "count": created}, ip=ctx.ip)  # fmt: skip
    db.commit()
    return {"created": created}
