"""One-off data repair for P1-1 (UI_UX_REVIEW_2026-11-30): remediation tasks created with priority "P3"
because priority_for() could not parse rank_key.

Rules (conservative; nothing is overwritten unless the cause is certain):
- Only OPEN tasks are candidates. Closed tasks (verified / risk_accepted / false_positive) are history and are
  only reported.
- A task whose priority was ever changed by a person (an audit `task.update` entry with a `priority` key) is
  skipped: that value is a human decision.
- Only tasks still at "P3" — the single value the bug could produce — whose finding now maps to a different
  priority are changed. Any other mismatch is reported as unexplained and left alone.
- Dry run by default. `apply` writes one audit entry per change (`task.priority_backfill`, with from/to and a
  run id) into the tenant's hash chain; `rollback(run)` restores the old values from those entries, unless the
  task has been changed by a person since.
Re-running `apply` is a no-op once the data is consistent.
"""

import uuid

from sqlalchemy import select

from app.audit import record
from app.db import bind_tenant, session_scope
from app.models import AuditLog, Finding, RemediationTask, Tenant
from app.remediation import CLOSED_STATES, priority_for

BUG_VALUE = "P3"
ACTION = "task.priority_backfill"
ROLLBACK_ACTION = "task.priority_backfill_rollback"
REASON = "P1-1：rank_key 解析錯誤，任務優先等級一律為 P3（2026-11-30 修正）"


def _manual_ids(db, tenant_id) -> set[str]:
    rows = db.scalars(
        select(AuditLog.target_id).where(
            AuditLog.tenant_id == tenant_id,
            AuditLog.action == "task.update",
            AuditLog.details.op("?")("priority"),  # jsonb key exists
        )
    )
    return set(rows)


def _classify(db, tenant_id):
    manual = _manual_ids(db, tenant_id)
    rows = db.execute(select(RemediationTask, Finding).join(Finding, Finding.id == RemediationTask.finding_id)).all()
    out = []
    for t, f in rows:
        expected = priority_for(f)
        if t.priority == expected:
            kind = "consistent"
        elif t.status in CLOSED_STATES:
            kind = "closed_history"
        elif str(t.id) in manual:
            kind = "manual"
        elif t.priority == BUG_VALUE:
            kind = "fix"
        else:
            kind = "unexplained"
        out.append((kind, t, expected))
    return out


def _tenants(db, tenant_id: str | None):
    q = select(Tenant).order_by(Tenant.name)
    if tenant_id:
        q = q.where(Tenant.id == uuid.UUID(tenant_id))
    return list(db.scalars(q))


def run(apply: bool = False, tenant_id: str | None = None) -> dict:
    run_id = uuid.uuid4().hex[:12]
    report = {"mode": "apply" if apply else "dry-run", "run": run_id if apply else None, "tenants": []}
    with session_scope() as db:
        for tn in _tenants(db, tenant_id):
            bind_tenant(db, tn.id)
            counts: dict[str, int] = {}
            by_status: dict[str, int] = {}
            changes = []
            for kind, t, expected in _classify(db, tn.id):
                counts[kind] = counts.get(kind, 0) + 1
                if kind != "fix":
                    continue
                by_status[t.status] = by_status.get(t.status, 0) + 1
                changes.append({"task": str(t.id), "status": t.status, "from": t.priority, "to": expected})
                if apply:
                    record(db, ACTION, tenant_id=tn.id, actor_user_id=None, target_type="remediation_task",
                           target_id=t.id, details={"from": t.priority, "to": expected, "run": run_id,
                                                    "reason": REASON})  # fmt: skip
                    t.priority = expected
            report["tenants"].append({"tenant": tn.name, "tenant_id": str(tn.id), "data_origin": tn.data_origin,
                                      "counts": counts, "to_change_by_status": by_status, "changes": changes})  # fmt: skip
        if not apply:
            db.rollback()
    return report


def rollback(run_id: str) -> dict:
    restored, skipped = [], []
    with session_scope() as db:
        for tn in _tenants(db, None):
            bind_tenant(db, tn.id)
            entries = db.scalars(
                select(AuditLog).where(AuditLog.tenant_id == tn.id, AuditLog.action == ACTION).order_by(AuditLog.id)
            ).all()
            for e in entries:
                if e.details.get("run") != run_id:
                    continue
                t = db.get(RemediationTask, uuid.UUID(e.target_id))
                later_manual = db.scalar(
                    select(AuditLog.id).where(
                        AuditLog.tenant_id == tn.id,
                        AuditLog.action == "task.update",
                        AuditLog.target_id == e.target_id,
                        AuditLog.id > e.id,
                        AuditLog.details.op("?")("priority"),
                    )
                )
                if t is None or later_manual or t.priority != e.details["to"]:
                    skipped.append(e.target_id)
                    continue
                record(db, ROLLBACK_ACTION, tenant_id=tn.id, actor_user_id=None, target_type="remediation_task",
                       target_id=t.id, details={"from": t.priority, "to": e.details["from"], "run": run_id})  # fmt: skip
                t.priority = e.details["from"]
                restored.append(e.target_id)
    return {"run": run_id, "restored": len(restored), "skipped": skipped}
