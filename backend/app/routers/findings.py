"""Findings, evidence, human decisions and AI explanations (P0 §4.1, P1 §5)."""

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import audit
from app.ai import EvidenceView, FindingView, explain
from app.db import get_db
from app.deps import Ctx, current_ctx, not_found, writer
from app.models import Asset, Decision, Explanation, Finding, GraphEdge, Tenant, User
from app.risk import priority_label

router = APIRouter(prefix="/api/findings", tags=["findings"])

OBS_ZH = {"fact": "觀測事實", "inference": "推論", "unknown": "未知"}


class StatusIn(BaseModel):
    status: Literal["open", "needs_confirmation", "accepted_risk", "remediated", "false_positive"]
    note: str = Field(default="", max_length=2000)


class DecisionIn(BaseModel):
    recommendation: str = Field(min_length=1, max_length=4000)
    outcome: Literal["approved", "rejected", "pending"]
    rationale: str = Field(default="", max_length=4000)


def finding_brief(f: Finding) -> dict:
    return {
        "id": str(f.id),
        "title": f.title,
        "severity": f.severity,
        "confidence": f.confidence,
        "status": f.status,
        "rule_id": f.rule_id,
        "source_module": f.source_module,
        "category": f.category,
        "rank_key": f.rank_key,
        "priority": priority_label(int(f.rank_key[:2])) if f.rank_key[:2].isdigit() else "P5",
        "asset_id": str(f.asset_id) if f.asset_id else None,
        "data_origin": f.data_origin,
        "federation_flag": f.federation_flag,
        "created_at": f.created_at.isoformat(),
        "analysis_id": str(f.analysis_id) if f.analysis_id else None,
    }


def get_finding(db: Session, ctx: Ctx, finding_id: uuid.UUID) -> Finding:
    f = db.scalar(
        select(Finding)
        .options(selectinload(Finding.evidence))
        .where(Finding.id == finding_id, Finding.tenant_id == ctx.tenant_id)
    )
    if f is None:
        raise not_found()
    return f


@router.get("")
def list_findings(
    status: str | None = None,
    severity: str | None = None,
    module: str | None = None,
    category: str | None = None,
    asset_id: uuid.UUID | None = None,
    limit: int = Query(200, le=1000),
    ctx: Ctx = Depends(current_ctx),
    db: Session = Depends(get_db),
):
    q = select(Finding).where(Finding.tenant_id == ctx.tenant_id)
    if status:
        q = q.where(Finding.status.in_(status.split(",")))
    if severity:
        q = q.where(Finding.severity.in_(severity.split(",")))
    if module:
        q = q.where(Finding.source_module == module)
    if category:
        q = q.where(Finding.category == category)
    if asset_id:
        q = q.where(Finding.asset_id == asset_id)
    rows = db.scalars(q.order_by(Finding.rank_key.desc(), Finding.created_at.desc()).limit(limit)).all()
    return [finding_brief(f) for f in rows]


@router.get("/{finding_id}")
def read_finding(finding_id: uuid.UUID, ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    f = get_finding(db, ctx, finding_id)
    asset = db.get(Asset, f.asset_id) if f.asset_id else None
    decisions = db.execute(
        select(Decision, User.display_name)
        .join(User, User.id == Decision.decided_by)
        .where(Decision.finding_id == f.id)
        .order_by(Decision.created_at.desc())
    ).all()
    exp = db.scalar(select(Explanation).where(Explanation.finding_id == f.id).order_by(Explanation.created_at.desc()))
    related = db.scalars(
        select(GraphEdge).where(
            GraphEdge.tenant_id == ctx.tenant_id,
            ((GraphEdge.src_type == "finding") & (GraphEdge.src_id == str(f.id)))
            | ((GraphEdge.dst_type == "finding") & (GraphEdge.dst_id == str(f.id))),
        )
    ).all()
    return {
        **finding_brief(f),
        "description": f.description,
        "recommendation": f.recommendation,
        "exposure": f.exposure,
        "rank_reasons": f.rank_reasons,
        "asset": {"id": str(asset.id), "name": asset.name, "criticality": asset.criticality, "exposure": asset.exposure}
        if asset
        else None,
        "evidence": [
            {
                "id": str(e.id),
                "observation": e.observation,
                "observation_zh": OBS_ZH[e.observation],
                "source_type": e.source_type,
                "tool": e.tool,
                "tool_version": e.tool_version,
                "rule_id": e.rule_id,
                "location": e.location,
                "content_sha256": e.content_sha256,
                "excerpt": e.redacted_excerpt,
                "detail": e.detail,
                "data_origin": e.data_origin,
                "collected_at": e.collected_at.isoformat(),
            }
            for e in f.evidence
        ],
        "decisions": [
            {
                "id": str(d.id),
                "recommendation": d.recommendation,
                "outcome": d.outcome,
                "rationale": d.rationale,
                "decided_by": name,
                "created_at": d.created_at.isoformat(),
            }
            for d, name in decisions
        ],
        "explanation": {
            "provider": exp.provider,
            "model": exp.model,
            "content": exp.content,
            "created_at": exp.created_at.isoformat(),
        }
        if exp
        else None,
        "graph": [
            {
                "src_type": g.src_type,
                "src_id": g.src_id,
                "dst_type": g.dst_type,
                "dst_id": g.dst_id,
                "relation": g.relation,
                "observation": g.observation,
            }
            for g in related
        ],
    }


@router.patch("/{finding_id}/status")
def set_status(
    finding_id: uuid.UUID, body: StatusIn, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)
):
    f = get_finding(db, ctx, finding_id)
    if body.status == "remediated":
        # ADR-037: "fixed" is never a checkbox. It comes from a rescan, or a second person for non-rescannable items.
        raise HTTPException(
            409, "「已修補」不能直接勾選：請建立改善任務，修正後重新掃描驗證，或由另一位管理者確認處置。"
        )
    old = f.status
    f.status = body.status
    audit.record(
        db,
        "finding.status",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="finding",
        target_id=f.id,
        details={"from": old, "to": body.status, "note": body.note},
        ip=ctx.ip,
    )
    db.commit()
    return finding_brief(f)


@router.post("/{finding_id}/decisions", status_code=201)
def add_decision(
    finding_id: uuid.UUID, body: DecisionIn, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)
):
    f = get_finding(db, ctx, finding_id)
    d = Decision(
        tenant_id=ctx.tenant_id,
        finding_id=f.id,
        recommendation=body.recommendation,
        outcome=body.outcome,
        rationale=body.rationale,
        decided_by=ctx.user.id,
    )
    db.add(d)
    db.flush()
    audit.record(
        db,
        "decision.record",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="finding",
        target_id=f.id,
        details={"outcome": body.outcome, "decision_id": str(d.id)},
        ip=ctx.ip,
    )
    db.commit()
    return {"id": str(d.id), "outcome": d.outcome}


@router.post("/{finding_id}/explain", status_code=201)
def explain_finding(finding_id: uuid.UUID, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)):
    f = get_finding(db, ctx, finding_id)
    asset = db.get(Asset, f.asset_id) if f.asset_id else None
    tenant = db.get(Tenant, ctx.tenant_id)
    view = FindingView(
        id=str(f.id),
        title=f.title,
        description=f.description,
        recommendation=f.recommendation,
        severity=f.severity,
        confidence=f.confidence,
        status=f.status,
        source_module=f.source_module,
        asset_name=asset.name if asset else None,
        rank_reasons=f.rank_reasons,
        evidence=[
            EvidenceView(str(e.id), e.observation, e.rule_id, e.location, e.redacted_excerpt, e.detail)
            for e in f.evidence
        ],
    )
    content, provider, model, digest = explain(view, tenant.llm_opt_in)
    exp = Explanation(
        tenant_id=ctx.tenant_id,
        finding_id=f.id,
        provider=provider,
        model=model,
        content=content.model_dump(),
        input_sha256=digest,
    )
    db.add(exp)
    audit.record(
        db,
        "ai.explain",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="finding",
        target_id=f.id,
        details={"provider": provider, "model": model, "input_sha256": digest},
        ip=ctx.ip,
    )
    db.commit()
    return {"provider": provider, "model": model, "content": content.model_dump()}
