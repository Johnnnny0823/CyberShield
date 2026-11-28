"""Candidate events (correlation) and the tenant's relational knowledge graph (P1, ADR-006)."""

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.correlation import correlate
from app.db import get_db
from app.deps import Ctx, current_ctx, not_found, writer
from app.models import Analysis, Asset, Decision, Event, Finding, GraphEdge, Indicator, User
from app.routers.findings import finding_brief

router = APIRouter(prefix="/api", tags=["events"])


class EventDecisionIn(BaseModel):
    recommendation: str = Field(min_length=1, max_length=4000)
    outcome: Literal["approved", "rejected", "pending"]
    rationale: str = Field(default="", max_length=4000)
    status: Literal["open", "confirmed", "dismissed"] | None = None


def event_dict(e: Event) -> dict:
    return {
        "id": str(e.id),
        "title": e.title,
        "kind": e.kind,
        "status": e.status,
        "basis": e.basis,
        "finding_ids": e.finding_ids,
        "window_start": e.window_start.isoformat(),
        "window_end": e.window_end.isoformat(),
        "created_at": e.created_at.isoformat(),
    }


@router.get("/events")
def list_events(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    rows = db.scalars(select(Event).where(Event.tenant_id == ctx.tenant_id).order_by(Event.window_end.desc())).all()
    return [event_dict(e) for e in rows]


@router.post("/events/correlate")
def run_correlation(ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)):
    evs = correlate(db, ctx.tenant_id)
    audit.record(
        db,
        "events.correlate",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        details={"events": len(evs)},
        ip=ctx.ip,
    )
    db.commit()
    return {"events": len(evs)}


@router.get("/events/{event_id}")
def read_event(event_id: uuid.UUID, ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    e = db.scalar(select(Event).where(Event.id == event_id, Event.tenant_id == ctx.tenant_id))
    if e is None:
        raise not_found()
    fs = db.scalars(
        select(Finding)
        .where(Finding.tenant_id == ctx.tenant_id, Finding.id.in_([uuid.UUID(i) for i in e.finding_ids]))
        .order_by(Finding.rank_key.desc())
    ).all()
    decisions = db.execute(
        select(Decision, User.display_name)
        .join(User, User.id == Decision.decided_by)
        .where(Decision.event_id == e.id)
        .order_by(Decision.created_at.desc())
    ).all()
    return {
        **event_dict(e),
        "findings": [finding_brief(f) for f in fs],
        "decisions": [
            {
                "id": str(d.id),
                "recommendation": d.recommendation,
                "outcome": d.outcome,
                "rationale": d.rationale,
                "decided_by": n,
                "created_at": d.created_at.isoformat(),
            }
            for d, n in decisions
        ],
    }


@router.post("/events/{event_id}/decisions", status_code=201)
def decide_event(
    event_id: uuid.UUID, body: EventDecisionIn, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)
):
    e = db.scalar(select(Event).where(Event.id == event_id, Event.tenant_id == ctx.tenant_id))
    if e is None:
        raise not_found()
    d = Decision(
        tenant_id=ctx.tenant_id,
        event_id=e.id,
        recommendation=body.recommendation,
        outcome=body.outcome,
        rationale=body.rationale,
        decided_by=ctx.user.id,
    )
    db.add(d)
    if body.status:
        e.status = body.status
        if body.status == "confirmed":
            e.kind = "confirmed_by_human"
    audit.record(
        db,
        "event.decision",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="event",
        target_id=e.id,
        details={"outcome": body.outcome, "status": body.status or e.status},
        ip=ctx.ip,
    )
    db.commit()
    return {"id": str(d.id)}


def _label(db: Session, ntype: str, nid: str) -> dict:
    model = {"asset": Asset, "finding": Finding, "indicator": Indicator, "event": Event, "analysis": Analysis}.get(
        ntype
    )
    obj = db.get(model, uuid.UUID(nid)) if model else None
    if obj is None:
        return {"label": f"{ntype}:{nid[:8]}"}
    if ntype == "asset":
        return {"label": obj.name, "criticality": obj.criticality}
    if ntype == "finding":
        return {"label": obj.title, "severity": obj.severity, "status": obj.status}
    if ntype == "indicator":
        return {"label": f"{obj.type}: {obj.value}"[:120]}
    if ntype == "event":
        return {"label": obj.title}
    return {"label": obj.title or obj.kind}


@router.get("/graph")
def graph(
    center: str | None = Query(None, description="type:id"),
    depth: int = Query(2, ge=1, le=3),
    limit: int = Query(300, le=1000),
    ctx: Ctx = Depends(current_ctx),
    db: Session = Depends(get_db),
):
    """Neighbourhood of a node (BFS over graph_edges), or the most recent edges when no center is given."""
    base = select(GraphEdge).where(GraphEdge.tenant_id == ctx.tenant_id)
    if center:
        ctype, cid = center.split(":", 1)
        frontier, seen_nodes, edges = {(ctype, cid)}, {(ctype, cid)}, {}
        for _ in range(depth):
            nxt = set()
            for t, i in frontier:
                for e in db.scalars(
                    base.where(
                        ((GraphEdge.src_type == t) & (GraphEdge.src_id == i))
                        | ((GraphEdge.dst_type == t) & (GraphEdge.dst_id == i))
                    )
                ).all():
                    edges[e.id] = e
                    for n in ((e.src_type, e.src_id), (e.dst_type, e.dst_id)):
                        if n not in seen_nodes:
                            seen_nodes.add(n)
                            nxt.add(n)
                if len(edges) >= limit:
                    break
            frontier = nxt
        edge_list = list(edges.values())[:limit]
    else:
        edge_list = db.scalars(base.order_by(GraphEdge.created_at.desc()).limit(limit)).all()
    nodes = {}
    for e in edge_list:
        for t, i in ((e.src_type, e.src_id), (e.dst_type, e.dst_id)):
            if (t, i) not in nodes:
                nodes[(t, i)] = {"id": f"{t}:{i}", "type": t, **_label(db, t, i)}
    return {
        "nodes": list(nodes.values()),
        "edges": [
            {
                "source": f"{e.src_type}:{e.src_id}",
                "target": f"{e.dst_type}:{e.dst_id}",
                "relation": e.relation,
                "observation": e.observation,
            }
            for e in edge_list
        ],
    }
