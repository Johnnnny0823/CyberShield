import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import Ctx, current_ctx
from app.incidents import (
    INCIDENT_CATEGORIES,
    PHASES,
    VERIFICATIONS,
    case_dict,
    incident_dict,
    kb_stats,
    playbook,
    tags_for_finding,
)
from app.models import KbCase, KbIncident, KbPassage, KbSource
from app.routers.findings import get_finding

router = APIRouter(prefix="/api", tags=["incident-intelligence"])
TAGS = {"all", "ransomware", "phishing", "credential_exposure", "supply_chain", "data_leak", "reporting"}


@router.get("/kb")
def kb_overview(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    return {
        "stats": kb_stats(db),
        "sources": [
            {
                k: getattr(s, k)
                for k in (
                    "key",
                    "name",
                    "publisher",
                    "url",
                    "version",
                    "retrieved_at",
                    "license_status",
                    "license_note",
                )
            }
            for s in db.scalars(select(KbSource).order_by(KbSource.key))
        ],
        "cases": [case_dict(c) for c in db.scalars(select(KbCase).order_by(KbCase.event_date.desc()))],
        "passages_by_phase": {
            p: len(db.scalars(select(KbPassage.id).where(KbPassage.phase == p)).all()) for p in PHASES
        },
    }


@router.get("/kb/incidents")
def kb_incidents(
    category: str = Query("", max_length=40),
    verification: str = Query("", max_length=20),
    year: int | None = Query(None, ge=2000, le=2100),
    q: str = Query("", max_length=100),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=10000),
    ctx: Ctx = Depends(current_ctx),
    db: Session = Depends(get_db),
):
    """Filterable listing of the Taiwan incident timeline (third-party compilation, facts + links only)."""
    conds = []
    if category:
        if category not in INCIDENT_CATEGORIES:
            raise HTTPException(422, "unknown category")
        conds.append(KbIncident.category == category)
    if verification:
        if verification not in VERIFICATIONS:
            raise HTTPException(422, "unknown verification status")
        conds.append(KbIncident.verification == verification)
    if year:
        conds.append(KbIncident.event_date.startswith(f"{year}-"))
    if q:
        conds.append(KbIncident.summary.contains(q, autoescape=True))
    total = db.scalar(select(func.count()).select_from(KbIncident).where(*conds))
    rows = db.scalars(
        select(KbIncident)
        .where(*conds)
        .order_by(KbIncident.event_date.desc(), KbIncident.id)
        .limit(limit)
        .offset(offset)
    ).all()
    facets = dict(db.execute(select(KbIncident.category, func.count()).group_by(KbIncident.category)).all())
    return {
        "total": total,
        "items": [incident_dict(i) for i in rows],
        "categories": [{"category": c, "count": facets.get(c, 0)} for c in INCIDENT_CATEGORIES],
        "verifications": list(VERIFICATIONS),
    }


@router.get("/kb/search")
def kb_search(
    q: str = Query("", max_length=500),
    tags: str = Query("", max_length=200),
    ctx: Ctx = Depends(current_ctx),
    db: Session = Depends(get_db),
):
    tag_list = sorted({t for t in tags.split(",") if t in TAGS} | {"all"})
    return playbook(db, q, tag_list)


@router.get("/findings/{finding_id}/playbook")
def finding_playbook(finding_id: uuid.UUID, ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    f = get_finding(db, ctx, finding_id)  # tenant-scoped; 404 across tenants
    return {"finding_id": str(f.id), **playbook(db, f"{f.title} {f.description}"[:500], tags_for_finding(f))}
