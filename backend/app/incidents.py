"""Incident Intelligence: curated knowledge base + citation-only retrieval (ADR-026, ADR-027, ADR-030).

There is no generative model here. Every recommendation sentence is a verbatim passage from a registered source
with its locator and licence status; when nothing relevant is found the answer says it cannot confirm.
Knowledge-base text is treated as untrusted data: it is returned as plain text and never executed or used as
instructions.
"""

import json
from dataclasses import dataclass

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import REPO_ROOT
from app.models import Finding, KbCase, KbPassage, KbSource

KB_DIR = REPO_ROOT / "fixtures" / "kb"
PHASES = ("prevention", "detection_response", "recovery")
PHASE_ZH = {"prevention": "事前預防", "detection_response": "事中偵測與應變", "recovery": "事後復原"}
MIN_SCORE = 0.25  # below this a passage is not considered supporting evidence (fixed before H9 evaluation)


# ----------------------------------------------------------------------------- import (admin role only)
def import_kb(db: Session) -> dict:
    """Idempotent upsert of fixtures/kb/*.json. Must run with the admin role (the app role has SELECT only)."""
    sources = json.loads((KB_DIR / "sources.json").read_text(encoding="utf-8"))["sources"]
    passages = json.loads((KB_DIR / "passages.json").read_text(encoding="utf-8"))["passages"]
    cases = json.loads((KB_DIR / "cases.json").read_text(encoding="utf-8"))["cases"]
    known = {s["key"] for s in sources}
    for s in sources:
        db.merge(KbSource(**s))
    db.flush()
    for p in passages:
        if p["source"] not in known or p["phase"] not in PHASES:
            raise ValueError(f"passage {p['id']}: unknown source or phase")
        db.merge(
            KbPassage(
                id=p["id"],
                source_key=p["source"],
                locator=p["locator"],
                phase=p["phase"],
                tags=p["tags"],
                applies_to=p["applies_to"],
                text=p["text"],
                truncated=p["truncated"],
            )
        )
    for c in cases:
        if c["source"] not in known:
            raise ValueError(f"case {c['id']}: unknown source")
        fields = {
            k: c.get(k)
            for k in (
                "event_date",
                "title",
                "organization",
                "industry",
                "attack_type",
                "tags",
                "company_statement",
                "root_cause",
                "impact",
                "response_actions",
                "media_claims",
                "evidence_level",
                "verification_status",
                "url",
            )
        }
        db.merge(KbCase(id=c["id"], source_key=c["source"], **fields))
    return {"sources": len(sources), "passages": len(passages), "cases": len(cases)}


# ----------------------------------------------------------------------------- query construction
def tags_for_finding(f: Finding) -> list[str]:
    r = f.rule_id
    tags = {"all"}
    if r.startswith(("MSG-", "URL-", "PAGE-", "INTEL-DOMAIN")):
        tags |= {"phishing", "credential_exposure"}
    if r.startswith(("CS-SECRET", "GITLEAKS-", "SKILL-SECRET", "MCP-PLAINTEXT-SECRET", "PRIV-SECRET")):
        tags |= {"credential_exposure"}
    if r.startswith(("CS-DEP", "INTEL-PACKAGE", "MCP-UNPINNED", "MCP-INTEL", "SKILL-UNPINNED", "SKILL-REMOTE-EXEC")):
        tags |= {"supply_chain"}
    if r.startswith(("PRIV-PII", "MSG-CREDENTIAL")):
        tags |= {"data_leak"}
    if "ransom" in f.title.lower() or "勒索" in f.title:
        tags |= {"ransomware"}
    return sorted(tags)


@dataclass
class Hit:
    passage: KbPassage
    source: KbSource
    score: float
    tag_overlap: list[str]


def search(db: Session, query: str, tags: list[str], k: int = 3, mode: str = "combined") -> dict[str, list[Hit]]:
    """Per-phase top-k passages. mode: combined | tags | text (used by the H9 ablation).

    score = 0.6 * tag_jaccard(specific tags) + 0.4 * pg_trgm word_similarity(query, passage)
    The generic tag 'all' only qualifies a passage when the query has no specific tags matching anything.
    """
    rows = db.execute(
        select(KbPassage, KbSource, func.word_similarity(query or "", KbPassage.text).label("sim")).join(
            KbSource, KbSource.key == KbPassage.source_key
        )
    ).all()
    qtags = set(tags) - {"all"}
    out: dict[str, list[Hit]] = {p: [] for p in PHASES}
    for passage, source, sim in rows:
        ptags = set(passage.tags)
        specific = sorted(qtags & ptags)
        jacc = len(specific) / len(qtags | (ptags - {"all"})) if (qtags or ptags - {"all"}) else 0.0
        generic = 0.3 if ("all" in ptags and "all" in tags) else 0.0
        tag_score = max(jacc, generic)
        if mode == "tags":
            score = tag_score
        elif mode == "text":
            score = float(sim or 0)
        else:
            score = 0.6 * tag_score + 0.4 * float(sim or 0)
        if mode == "combined" and tag_score == 0 and float(sim or 0) < 0.3:
            continue
        out[passage.phase].append(Hit(passage, source, round(score, 4), specific))
    for p in PHASES:
        out[p] = [h for h in sorted(out[p], key=lambda h: (-h.score, h.passage.id)) if h.score >= MIN_SCORE][:k]
    return out


def related_cases(db: Session, tags: list[str], limit: int = 3) -> list[KbCase]:
    specific = set(tags) - {"all"}
    cases = db.scalars(select(KbCase).order_by(KbCase.event_date.desc())).all()
    ranked = [c for c in cases if specific & set(c.tags)]
    return ranked[:limit]


def hit_dict(h: Hit, n: int) -> dict:
    return {
        "ref": n,
        "passage_id": h.passage.id,
        "text": h.passage.text,
        "truncated": h.passage.truncated,
        "locator": h.passage.locator,
        "applies_to": h.passage.applies_to,
        "score": h.score,
        "matched_tags": h.tag_overlap,
        "source": {
            "key": h.source.key,
            "name": h.source.name,
            "publisher": h.source.publisher,
            "url": h.source.url,
            "version": h.source.version,
            "retrieved_at": h.source.retrieved_at,
            "license_status": h.source.license_status,
        },
    }


def case_dict(c: KbCase) -> dict:
    return {
        k: getattr(c, k)
        for k in (
            "id",
            "event_date",
            "title",
            "organization",
            "industry",
            "attack_type",
            "company_statement",
            "root_cause",
            "impact",
            "response_actions",
            "media_claims",
            "evidence_level",
            "verification_status",
            "url",
        )
    }


def playbook(db: Session, query: str, tags: list[str]) -> dict:
    hits = search(db, query, tags)
    n = 0
    phases = []
    for p in PHASES:
        items = []
        for h in hits[p]:
            n += 1
            items.append(hit_dict(h, n))
        phases.append(
            {
                "phase": p,
                "phase_zh": PHASE_ZH[p],
                "items": items,
                "status": "supported" if items else "insufficient_evidence",
                "message": None if items else "無法確認：知識庫中沒有足夠相關的已查證來源，請洽資安專業人員。",
            }
        )
    return {
        "query": query,
        "tags": tags,
        "phases": phases,
        "related_cases": [case_dict(c) for c in related_cases(db, tags)],
        "method": "引用式檢索（標籤＋pg_trgm 相似度），未使用生成模型；每一句皆為來源原文。",
        "disclaimer": "建議依來源原文列出，是否適用於你的情境需由人員確認；歷史案例僅列來源揭露的事實，不推論原因。",
    }


def kb_stats(db: Session) -> dict:
    return {
        "sources": db.scalar(select(func.count()).select_from(KbSource)),
        "passages": db.scalar(select(func.count()).select_from(KbPassage)),
        "cases": db.scalar(select(func.count()).select_from(KbCase)),
        "trgm": bool(db.execute(text("SELECT 1 FROM pg_extension WHERE extname='pg_trgm'")).first()),
    }
