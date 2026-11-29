"""Real, legal, refreshable threat intelligence (PRODUCT_USABILITY_REVIEW §6, ADR-038).

First feed: 165 反詐騙諮詢專線「遭停止解析涉詐網站」(內政部警政署, data.gov.tw 176455, 政府資料開放授權條款第1版,
monthly). Imported by the admin CLI into read-only tables; analyses look domains up and — crucially — say so
explicitly when the feed is missing or stale, so "no match" is never presented as "safe".
"""

import csv
import hashlib
import io
import urllib.request

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.models import IntelDomain, IntelFeed, now

TW165 = {
    "name": "tw165",
    "title": "165反詐騙諮詢專線_遭停止解析涉詐網站（內政部警政署）",
    "source_url": "https://data.gov.tw/dataset/176455",
    "download": "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/EE729886-B4AC-4667-80B2-347102658458/download",
    "license": "政府資料開放授權條款第1版；資料來源：內政部警政署",
    "max_age_days": 45,  # monthly feed + margin
}
TOOL = "cybershield-intel-feeds"
VERSION = "0.1.0"


def _clean_domain(d: str) -> str:
    d = d.strip().lower().rstrip(".")
    for prefix in ("http://", "https://"):
        d = d.removeprefix(prefix)
    return d.split("/")[0].removeprefix("www.")


def import_tw165(db: Session, data: bytes | None = None) -> dict:
    """Replace the tw165 feed. Must run with the ADMIN role (the app role can only read)."""
    if data is None:
        req = urllib.request.Request(TW165["download"], headers={"User-Agent": "CyberShield-research-prototype/0.1"})  # noqa: S310
        with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - fixed government URL
            data = r.read()
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    if not rows or "網域" not in rows[0]:
        raise ValueError("unexpected CSV layout; refusing to import")
    latest: dict[str, tuple[str, str]] = {}
    for r in rows:
        d = _clean_domain(r["網域"])
        if not d or len(d) > 253 or "." not in d:
            continue
        period = (r.get("民國年月") or "").strip()[:20]
        if d not in latest or period > latest[d][1]:
            latest[d] = ((r.get("網站性質") or "未標示").strip()[:40], period)
    db.execute(IntelDomain.__table__.delete().where(IntelDomain.feed == "tw165"))
    db.merge(
        IntelFeed(
            name="tw165", title=TW165["title"], source_url=TW165["source_url"], license=TW165["license"],
            retrieved_at=now(), latest_period=max(p for _, p in latest.values()), sha256=hashlib.sha256(data).hexdigest(),
            rows=len(latest), max_age_days=TW165["max_age_days"],
        )
    )  # fmt: skip
    db.flush()
    db.execute(
        IntelDomain.__table__.insert(),
        [{"domain": d, "feed": "tw165", "category": c, "period": p} for d, (c, p) in latest.items()],
    )
    return {"feed": "tw165", "domains": len(latest), "latest_period": max(p for _, p in latest.values())}


def feed_status(db: Session) -> list[dict]:
    out = []
    for f in db.scalars(select(IntelFeed)):
        age = (now() - f.retrieved_at).days
        out.append(
            {
                "name": f.name, "title": f.title, "source_url": f.source_url, "license": f.license,
                "retrieved_at": f.retrieved_at.isoformat(), "latest_period": f.latest_period, "rows": f.rows,
                "age_days": age, "stale": age > f.max_age_days,
            }
        )  # fmt: skip
    return out


def enrich(db: Session, result: AnalyzerResult) -> AnalyzerResult:
    """Add real-intel matches for the URLs found in a message, and an explicit limitation if intel is unusable."""
    feeds = {f["name"]: f for f in feed_status(db)}
    tw = feeds.get("tw165")
    if tw is None:
        result.limitations.append("臺灣 165 涉詐網域情資尚未匯入：網址沒有命中「不代表」安全。")
        result.meta["intel_status"] = "unavailable"
        return result
    if tw["stale"]:
        result.limitations.append(
            f"臺灣 165 涉詐網域情資已 {tw['age_days']} 天未更新（資料至民國 {tw['latest_period']}），可能漏掉新的詐騙網域。"
        )
        result.meta["intel_status"] = "stale"
    else:
        result.meta["intel_status"] = "ok"
    candidates: set[str] = set()
    for u in result.meta.get("urls", []):
        for k in ("registered", "host"):
            if u.get(k):
                candidates.add(_clean_domain(u[k]))
    if not candidates:
        return result
    hits = db.scalars(select(IntelDomain).where(IntelDomain.feed == "tw165", IntelDomain.domain.in_(candidates))).all()
    for h in {h.domain: h for h in hits}.values():
        result.findings.append(
            FindingDraft(
                "INTEL-TW165-DOMAIN",
                "網址列在 165 反詐騙「遭停止解析涉詐網站」",
                f"網域 {h.domain} 已被警政署依詐欺犯罪危害防制條例停止解析（{h.period}，網站性質：{h.category}）。",
                "不要點擊或輸入任何資料；提醒可能收到相同訊息的同仁，必要時撥打 165 諮詢。",
                "high",
                "confirmed",
                [
                    EvidenceDraft(
                        observation="fact", source_type="intel", tool=TOOL, tool_version=VERSION,
                        rule_id="INTEL-TW165-DOMAIN", location=f"tw165:{h.domain}", content=h.domain,
                        excerpt=f"{h.domain}（165 停止解析清單，{h.period}，{h.category}）",
                        detail=f"來源：{tw['title']}；授權：{tw['license']}；匯入：{tw['retrieved_at'][:10]}",
                    )
                ],
                indicators=[("domain", h.domain)],
                location_key=f"INTEL-TW165-DOMAIN|{h.domain}",
            )
        )  # fmt: skip
    return result
