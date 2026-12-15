"""Remediation tasks API (ADR-037). Completion is verified (rescan or a second person), never just ticked."""

import uuid
from datetime import date, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.db import get_db
from app.deps import Ctx, current_ctx, require_role, writer
from app.models import Finding, Membership, RemediationTask, User, now
from app.remediation import (
    BASIS_ZH,
    CLOSED_STATES,
    attestation_evidence,
    default_steps,
    expire_risk_acceptances,
    method_for,
    priority_for,
    verification_basis,
)
from app.routers.findings import get_finding

router = APIRouter(prefix="/api", tags=["remediation"])

STATUS_ZH = {
    "todo": "待處理",
    "in_progress": "處理中",
    "fix_submitted": "已提交修補，待驗證",
    "verified": "已驗證",
    "verification_failed": "驗證未通過",
    "risk_accepted": "接受風險",
    "false_positive": "誤報",
}


def _member_ids(db: Session, tenant_id) -> set[uuid.UUID]:
    return set(db.scalars(select(Membership.user_id).where(Membership.tenant_id == tenant_id)))


def _names(db: Session, ids) -> dict:
    ids = [i for i in ids if i]
    return {u.id: u.display_name for u in db.scalars(select(User).where(User.id.in_(ids)))} if ids else {}


def task_dict(db: Session, t: RemediationTask, f: Finding | None = None) -> dict:
    f = f or db.get(Finding, t.finding_id)
    names = _names(db, [t.owner_user_id, t.submitted_by, t.verified_by])
    today = date.today()
    return {
        "id": str(t.id),
        "finding": {
            "id": str(f.id),
            "title": f.title,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "source_module": f.source_module,
            "status": f.status,
            "recommendation": f.recommendation,
        },
        "owner": {"id": str(t.owner_user_id), "name": names.get(t.owner_user_id)} if t.owner_user_id else None,
        "external_owner": t.external_owner or None,
        "external_contact": t.external_contact or None,
        "priority": t.priority,
        "due_date": t.due_date.isoformat() if t.due_date else None,
        "overdue": bool(t.due_date and t.due_date < today and t.status not in CLOSED_STATES),
        "steps": t.steps,
        "status": t.status,
        "status_zh": STATUS_ZH[t.status],
        "verification_method": t.verification_method,
        "verification_hint": (
            "修正後匯入同一工具的新 nmap 報告；只有報告明確回報此連接埠為 closed，才會標記為已驗證（filtered、無回應或未掃描都不算）。"
            if t.verification_method == "rescan" and f.source_module == "exposure"
            else "修正後對同一資產重新掃描，系統未再偵測到才會標記為已驗證。"
            if t.verification_method == "rescan"
            else "此類發現無法重新掃描；提交處置說明後，需由另一位管理者確認（人工確認，未經重新掃描驗證）。"
        ),
        "fix_note": t.fix_note,
        "submitted_by": names.get(t.submitted_by),
        "submitted_at": t.submitted_at.isoformat() if t.submitted_at else None,
        "verified_at": t.verified_at.isoformat() if t.verified_at else None,
        "verified_by": names.get(t.verified_by) if t.verified_by else ("系統（重新掃描）" if t.verified_at else None),
        "verification_analysis_id": str(t.verification_analysis_id) if t.verification_analysis_id else None,
        "verification_note": t.verification_note,
        "risk_reason": t.risk_reason,
        "risk_until": t.risk_until.isoformat() if t.risk_until else None,
        "risk_expiring_soon": bool(t.status == "risk_accepted" and t.risk_until and (t.risk_until - today).days <= 14),
        "self_attested": bool(t.self_attested),
        "verification_basis": verification_basis(t),
        "verification_basis_zh": BASIS_ZH.get(verification_basis(t) or "", None),
        "created_at": t.created_at.isoformat(),
        "updated_at": t.updated_at.isoformat(),
    }


def _task(db: Session, ctx: Ctx, task_id: uuid.UUID) -> RemediationTask:
    t = db.get(RemediationTask, task_id)
    if t is None or t.tenant_id != ctx.tenant_id:
        raise HTTPException(404, "找不到資源")
    return t


def _audit(db, ctx, action, t, **details):
    audit.record(db, action, tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id, target_type="remediation_task",
                 target_id=t.id, details=details, ip=ctx.ip)  # fmt: skip


class CreateIn(BaseModel):
    owner_user_id: uuid.UUID | None = None
    due_date: date | None = None
    external_owner: str = Field(default="", max_length=120)
    external_contact: str = Field(default="", max_length=120)


@router.post("/findings/{finding_id}/task", status_code=201)
def create_task(finding_id: uuid.UUID, body: CreateIn, ctx: Ctx = Depends(writer()), db: Session = Depends(get_db)):
    f = get_finding(db, ctx, finding_id)
    if db.scalar(select(RemediationTask).where(RemediationTask.finding_id == f.id)):
        raise HTTPException(409, "此發現事項已有改善任務")
    if f.status in ("remediated", "false_positive", "accepted_risk"):
        raise HTTPException(409, "此發現事項已結案")
    if body.owner_user_id and body.owner_user_id not in _member_ids(db, ctx.tenant_id):
        raise HTTPException(422, "負責人必須是本企業成員")
    method = method_for(f)
    t = RemediationTask(
        tenant_id=ctx.tenant_id, finding_id=f.id, owner_user_id=body.owner_user_id, priority=priority_for(f),
        due_date=body.due_date, steps=default_steps(f, method), verification_method=method, created_by=ctx.user.id,
        external_owner=body.external_owner.strip(), external_contact=body.external_contact.strip(),
    )  # fmt: skip
    db.add(t)
    db.flush()
    _audit(db, ctx, "task.create", t, finding=str(f.id), method=method)
    db.commit()
    return task_dict(db, t, f)


@router.get("/tasks")
def list_tasks(
    scope: Literal["all", "mine", "open"] = "open",
    ctx: Ctx = Depends(current_ctx),
    db: Session = Depends(get_db),
):
    if expire_risk_acceptances(db, ctx.tenant_id):
        db.commit()
    q = select(RemediationTask, Finding).join(Finding, Finding.id == RemediationTask.finding_id)
    q = q.where(RemediationTask.tenant_id == ctx.tenant_id)
    if scope == "mine":
        q = q.where(RemediationTask.owner_user_id == ctx.user.id)
    if scope in ("mine", "open"):
        q = q.where(RemediationTask.status.not_in(CLOSED_STATES))
    rows = db.execute(q.order_by(RemediationTask.priority, RemediationTask.due_date.nulls_last())).all()
    return [task_dict(db, t, f) for t, f in rows]


@router.get("/findings/{finding_id}/task")
def get_task_for_finding(finding_id: uuid.UUID, ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    f = get_finding(db, ctx, finding_id)
    if expire_risk_acceptances(db, ctx.tenant_id):
        db.commit()
        db.refresh(f)
    t = db.scalar(select(RemediationTask).where(RemediationTask.finding_id == f.id))
    return task_dict(db, t, f) if t else None


class Step(BaseModel):
    text: str = Field(min_length=1, max_length=500)
    done: bool = False


class UpdateIn(BaseModel):
    owner_user_id: uuid.UUID | None = None
    clear_owner: bool = False
    priority: Literal["P1", "P2", "P3", "P4", "P5"] | None = None
    due_date: date | None = None
    steps: list[Step] | None = Field(default=None, max_length=20)
    status: Literal["todo", "in_progress"] | None = None  # verified/closed states are never set here
    external_owner: str | None = Field(default=None, max_length=120)  # "" clears
    external_contact: str | None = Field(default=None, max_length=120)


@router.patch("/tasks/{task_id}")
def update_task(task_id: uuid.UUID, body: UpdateIn, ctx: Ctx = Depends(writer()), db: Session = Depends(get_db)):
    t = _task(db, ctx, task_id)
    if t.status in CLOSED_STATES:
        raise HTTPException(409, "任務已結案；如需重新處理請由管理者重新開啟")
    changes = {}
    if body.owner_user_id:
        if body.owner_user_id not in _member_ids(db, ctx.tenant_id):
            raise HTTPException(422, "負責人必須是本企業成員")
        t.owner_user_id, changes["owner"] = body.owner_user_id, str(body.owner_user_id)
    if body.clear_owner:
        t.owner_user_id, changes["owner"] = None, None
    if body.external_owner is not None:
        t.external_owner = changes["external_owner"] = body.external_owner.strip()
    if body.external_contact is not None:
        t.external_contact = changes["external_contact"] = body.external_contact.strip()
    if body.priority:
        t.priority, changes["priority"] = body.priority, body.priority
    if body.due_date:
        t.due_date, changes["due_date"] = body.due_date, body.due_date.isoformat()
    if body.steps is not None:
        t.steps, changes["steps"] = [s.model_dump() for s in body.steps], len(body.steps)
    if body.status:
        if t.status == "fix_submitted":
            raise HTTPException(409, "已提交修補，正在等待驗證")
        t.status, changes["status"] = body.status, body.status
    t.updated_at = now()
    _audit(db, ctx, "task.update", t, **changes)
    db.commit()
    return task_dict(db, t)


class NoteIn(BaseModel):
    note: str = Field(min_length=2, max_length=2000)


@router.post("/tasks/{task_id}/submit")
def submit_fix(task_id: uuid.UUID, body: NoteIn, ctx: Ctx = Depends(writer()), db: Session = Depends(get_db)):
    t = _task(db, ctx, task_id)
    if t.status not in ("todo", "in_progress", "verification_failed"):
        raise HTTPException(409, f"目前狀態「{STATUS_ZH[t.status]}」不能提交修補")
    t.status, t.fix_note, t.submitted_by, t.submitted_at = "fix_submitted", body.note, ctx.user.id, now()
    t.updated_at = now()
    _audit(db, ctx, "task.submit_fix", t, method=t.verification_method)
    db.commit()
    return task_dict(db, t)


@router.post("/tasks/{task_id}/confirm")
def confirm(task_id: uuid.UUID, body: NoteIn, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    """Second-person confirmation, only for findings that cannot be rescanned."""
    t = _task(db, ctx, task_id)
    if t.verification_method != "second_person":
        raise HTTPException(409, "此發現事項可重新掃描：請對同一資產重新掃描，由系統驗證")
    if t.status != "fix_submitted":
        raise HTTPException(409, "需先由處理人提交處置說明")
    self_attest = ctx.user.id in (t.submitted_by, t.owner_user_id)
    if self_attest:
        # ADR-041: only when the company has no second administrator, only after a cooling-off period, and the
        # result is labelled as NOT independently verified. Multi-admin companies keep the second-person rule.
        admins = db.scalar(
            select(func.count()).select_from(Membership)
            .where(Membership.tenant_id == ctx.tenant_id, Membership.role.in_(("owner", "admin")))
        )  # fmt: skip
        if admins > 1:
            raise HTTPException(403, "確認者不能是處理人或提交人本人（貴公司有其他管理者，請由他確認）")
        wait = get_settings().self_attest_cooldown_days
        if not t.submitted_at or now() - t.submitted_at < timedelta(days=wait):
            raise HTTPException(409, f"單人企業的自我確認需在提交後等待 {wait} 天，避免倉促結案")
        if len(body.note.strip()) < 20:
            raise HTTPException(422, "自我確認需要具體說明你如何確認（至少 20 個字）")
    f = db.get(Finding, t.finding_id)
    t.status, t.verified_at, t.verified_by, t.verification_note = "verified", now(), ctx.user.id, body.note
    t.self_attested = self_attest
    t.updated_at = now()
    f.status = "remediated"
    f.evidence.append(attestation_evidence(f, t, ctx.user.display_name, self_attested=self_attest))
    _audit(db, ctx, "task.confirm", t, method="self_attested" if self_attest else "second_person")
    db.commit()
    return task_dict(db, t, f)


class RiskIn(BaseModel):
    reason: str = Field(min_length=5, max_length=2000)
    until: date


@router.post("/tasks/{task_id}/accept-risk")
def accept_risk(task_id: uuid.UUID, body: RiskIn, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    t = _task(db, ctx, task_id)
    if t.status in CLOSED_STATES:
        raise HTTPException(409, "任務已結案")
    if body.until <= date.today():
        raise HTTPException(422, "接受風險需要一個未來的重新檢視日期")
    f = db.get(Finding, t.finding_id)
    t.status, t.risk_reason, t.risk_until, t.updated_at = "risk_accepted", body.reason, body.until, now()
    f.status = "accepted_risk"
    _audit(db, ctx, "task.accept_risk", t, until=body.until.isoformat())
    db.commit()
    return task_dict(db, t, f)


class ReasonIn(BaseModel):
    reason: str = Field(min_length=5, max_length=2000)


@router.post("/tasks/{task_id}/false-positive")
def false_positive(
    task_id: uuid.UUID, body: ReasonIn, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)
):
    t = _task(db, ctx, task_id)
    if t.status in CLOSED_STATES:
        raise HTTPException(409, "任務已結案")
    f = db.get(Finding, t.finding_id)
    t.status, t.verification_note, t.updated_at = "false_positive", body.reason, now()
    f.status = "false_positive"
    _audit(db, ctx, "task.false_positive", t)
    db.commit()
    return task_dict(db, t, f)


@router.post("/tasks/{task_id}/reopen")
def reopen(task_id: uuid.UUID, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    t = _task(db, ctx, task_id)
    if t.status not in ("risk_accepted", "false_positive"):
        raise HTTPException(409, "只有「接受風險」或「誤報」可以重新開啟；已驗證的請重新掃描")
    f = db.get(Finding, t.finding_id)
    t.status, t.updated_at = "todo", now()
    f.status = "open"
    _audit(db, ctx, "task.reopen", t)
    db.commit()
    return task_dict(db, t, f)


@router.get("/users/assignable")
def assignable(ctx: Ctx = Depends(require_role("analyst")), db: Session = Depends(get_db)):
    """Who a task can be assigned to: names only (no e-mail), for any analyst."""
    rows = db.execute(
        select(User.id, User.display_name, Membership.role)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.tenant_id == ctx.tenant_id, User.is_active.is_(True))
        .order_by(User.display_name)
    ).all()
    return [{"id": str(r.id), "name": r.display_name, "role": r.role} for r in rows]
