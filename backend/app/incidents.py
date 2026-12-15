"""Incident Intelligence: curated knowledge base + citation-only retrieval (ADR-026, ADR-027, ADR-030).

There is no generative model here. Every recommendation sentence is a verbatim passage from a registered source
with its locator and licence status; when nothing relevant is found the answer says it cannot confirm.
Knowledge-base text is treated as untrusted data: it is returned as plain text and never executed or used as
instructions.
"""

import hashlib
import json
from dataclasses import dataclass

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import REPO_ROOT
from app.models import Finding, KbCase, KbIncident, KbPassage, KbSource

KB_DIR = REPO_ROOT / "fixtures" / "kb"
PHASES = ("prevention", "detection_response", "recovery")
PHASE_ZH = {"prevention": "事前預防", "detection_response": "事中偵測與應變", "recovery": "事後復原"}
MIN_SCORE = 0.25  # below this a passage is not considered supporting evidence (fixed before H9 evaluation)

# Taiwan incident timeline (ipas-quiz snapshot, ADR-031). Categories are the site's own; only five map to the
# finding tags used here. The others are listed and filterable but never attached to a finding playbook.
INCIDENT_SOURCE = "ipas-quiz-tw-incidents"
INCIDENT_FILE = "ipas_incidents_snapshot.json"
CATEGORY_TAGS = {
    "勒索": ["ransomware"],
    "資料外洩": ["data_leak"],
    "網路釣魚與詐騙": ["phishing"],
    "帳號盜用": ["credential_exposure"],
    "供應鏈與委外": ["supply_chain"],
}
INCIDENT_CATEGORIES = (
    "勒索",
    "資料外洩",
    "阻斷服務",
    "網站竄改",
    "網路釣魚與詐騙",
    "帳號盜用",
    "供應鏈與委外",
    "漏洞遭利用",
    "惡意程式感染",
    "遭攻擊（手法未說明）",
    "服務中斷",
    "其他",
)
VERIFICATIONS = ("當事方已證實", "僅第三方宣稱", "當事方已澄清", "調查中")
CONFIRMED = "當事方已證實"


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
    incidents = import_incidents(db, known)
    return {"sources": len(sources), "passages": len(passages), "cases": len(cases), "incidents": incidents}


def _http_url(u: str) -> str:
    if not isinstance(u, str) or not u.startswith(("https://", "http://")) or len(u) > 1000:
        raise ValueError(f"incident news link is not an http(s) URL: {u!r}")
    return u


def incident_id(e: dict) -> str:
    """Stable id from the fields that identify an event on the site (the site itself publishes no id)."""
    return "IPAS-" + hashlib.sha256(f"{e['date']}|{e['org']}|{e['cat']}".encode()).hexdigest()[:12]


def validate_events(events: list[dict]) -> None:
    """Shared by the importer and the snapshot refresher: reject anything outside the expected shape."""
    seen = set()
    for e in events:
        if e["cat"] not in INCIDENT_CATEGORIES or e["ver"] not in VERIFICATIONS:
            raise ValueError(f"incident {e['date']}: unknown category or verification status")
        if not isinstance(e["org"], str) or not e["org"] or len(e["org"]) > 500:
            raise ValueError(f"incident {e['date']}: invalid summary")
        for n in e["news"]:
            _http_url(n["u"])
        iid = incident_id(e)
        if iid in seen:
            raise ValueError(f"duplicate incident {iid}")
        seen.add(iid)


def import_incidents(db: Session, known_sources: set[str]) -> int:
    """Replace the timeline snapshot (delete + insert: the snapshot is the unit of versioning).

    Fields are validated against the site's closed vocabularies; links must be http(s) so the UI never renders a
    javascript: or data: URL from third-party data. News items keep date, headline, outlet and link only.
    """
    path = KB_DIR / INCIDENT_FILE
    if not path.exists():
        return 0
    if INCIDENT_SOURCE not in known_sources:
        raise ValueError(f"{INCIDENT_FILE}: source {INCIDENT_SOURCE} is not registered in sources.json")
    events = json.loads(path.read_text(encoding="utf-8"))["events"]
    validate_events(events)
    rows = []
    for e in events:
        iid = incident_id(e)
        rows.append(
            {
                "id": iid,
                "source_key": INCIDENT_SOURCE,
                "event_date": e["date"][:10],
                "summary": e["org"],
                "category": e["cat"],
                "kind": e["kind"],
                "verification": e["ver"],
                "industry": e["ind"],
                "ai_related": bool(e["ai"]),
                "international": bool(e["intl"]),
                "tags": CATEGORY_TAGS.get(e["cat"], []),
                "news": [
                    {"date": n.get("d"), "title": n["t"], "outlet": n.get("s"), "url": _http_url(n["u"])}
                    for n in e["news"]
                ],
            }
        )
    db.execute(KbIncident.__table__.delete().where(KbIncident.source_key == INCIDENT_SOURCE))
    if rows:
        db.execute(KbIncident.__table__.insert(), rows)
    return len(rows)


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
    if f.source_module == "exposure":
        tags |= {
            "ransomware"
        }  # CISA lists exposed services and unpatched internet-facing systems as ransomware entry points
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


def incident_dict(i: KbIncident) -> dict:
    return {
        "id": i.id,
        "event_date": i.event_date,
        "summary": i.summary,
        "category": i.category,
        "kind": i.kind,
        "verification": i.verification,
        "industry": i.industry,
        "ai_related": i.ai_related,
        "international": i.international,
        "news": i.news,
    }


def taiwan_incident_stats(db: Session, tags: list[str], recent: int = 3) -> dict | None:
    """Counts and recent confirmed examples for the timeline categories matching the finding's tags.

    Descriptive only: these are counts of a third-party compilation, not a risk estimate and not a base rate.
    Returns None when no specific tag maps to a timeline category.
    """
    cats = sorted(c for c, t in CATEGORY_TAGS.items() if set(t) & (set(tags) - {"all"}))
    if not cats:
        return None
    where = KbIncident.category.in_(cats)
    by_ver = dict(
        db.execute(select(KbIncident.verification, func.count()).where(where).group_by(KbIncident.verification)).all()
    )
    by_cat = dict(
        db.execute(select(KbIncident.category, func.count()).where(where).group_by(KbIncident.category)).all()
    )
    span = db.execute(select(func.min(KbIncident.event_date), func.max(KbIncident.event_date))).one()
    latest = db.scalars(
        select(KbIncident)
        .where(where, KbIncident.verification == CONFIRMED)
        .order_by(KbIncident.event_date.desc(), KbIncident.id)
        .limit(recent)
    ).all()
    src = db.get(KbSource, INCIDENT_SOURCE)
    return {
        "categories": cats,
        "total": sum(by_ver.values()),
        "confirmed": by_ver.get(CONFIRMED, 0),
        "by_verification": {v: by_ver.get(v, 0) for v in VERIFICATIONS},
        "by_category": {c: by_cat.get(c, 0) for c in cats},
        "period": {"from": span[0], "to": span[1]},
        "recent_confirmed": [incident_dict(i) for i in latest],
        "source": {"name": src.name, "url": src.url, "version": src.version, "license_status": src.license_status}
        if src
        else None,
        "note": "第三方彙整的公開事件計數，僅描述「曾公開報導過的同類事件」，不代表發生機率或你的風險；"
        "事件內容以原始新聞為準，本專案未逐筆查證。",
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
        "taiwan_incidents": taiwan_incident_stats(db, tags),
        "method": "引用式檢索（標籤＋pg_trgm 相似度），未使用生成模型；每一句皆為來源原文。",
        "disclaimer": "建議依來源原文列出，是否適用於你的情境需由人員確認；歷史案例僅列來源揭露的事實，不推論原因。",
    }


def kb_stats(db: Session) -> dict:
    return {
        "sources": db.scalar(select(func.count()).select_from(KbSource)),
        "passages": db.scalar(select(func.count()).select_from(KbPassage)),
        "cases": db.scalar(select(func.count()).select_from(KbCase)),
        "incidents": db.scalar(select(func.count()).select_from(KbIncident)),
        "trgm": bool(db.execute(text("SELECT 1 FROM pg_extension WHERE extname='pg_trgm'")).first()),
    }
