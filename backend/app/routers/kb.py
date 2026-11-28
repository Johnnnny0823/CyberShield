import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import Ctx, current_ctx
from app.incidents import PHASES, case_dict, kb_stats, playbook, tags_for_finding
from app.models import KbCase, KbPassage, KbSource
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
