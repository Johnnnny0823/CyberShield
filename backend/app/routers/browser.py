"""Browser extension integration (ADR-024, ADR-025).

Device tokens are write-only credentials (`browser:report`). The extension reports rule IDs plus minimal,
already-redacted evidence; the server takes title/severity/recommendation from fixtures/rules/browser_rules.json
(never from the client) and stores every report as `needs_confirmation`. Page content and prompts are never
accepted: the schema forbids extra fields and bounds every string.
"""

import hashlib
import json
import re
import uuid
from datetime import timedelta
from functools import lru_cache
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import audit
from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.config import REPO_ROOT
from app.db import bind_tenant, get_db
from app.deps import Ctx, require_role, writer
from app.findings_service import persist
from app.models import Analysis, DeviceToken, now
from app.security import new_token, sha256_hex

router = APIRouter(tags=["browser"])

MAX_REPORTS_PER_HOUR = 120
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}$")
COUNT_KEY_RE = re.compile(r"^[a-z0-9_]{1,40}$")


@lru_cache
def catalog() -> dict:
    return json.loads((REPO_ROOT / "fixtures" / "rules" / "browser_rules.json").read_text(encoding="utf-8"))["rules"]


# ----------------------------------------------------------------------------- device tokens (dashboard side)
class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    days: int = Field(default=90, ge=1, le=365)


@router.get("/api/device-tokens")
def list_tokens(ctx: Ctx = Depends(require_role("admin")), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(DeviceToken).where(DeviceToken.tenant_id == ctx.tenant_id).order_by(DeviceToken.created_at.desc())
    ).all()
    return [
        {
            "id": str(t.id),
            "name": t.name,
            "scopes": t.scopes,
            "created_at": t.created_at.isoformat(),
            "expires_at": t.expires_at.isoformat(),
            "revoked": t.revoked_at is not None,
            "last_used_at": t.last_used_at.isoformat() if t.last_used_at else None,
        }
        for t in rows
    ]


@router.post("/api/device-tokens", status_code=201)
def create_token(body: TokenIn, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    raw = "csdt_" + new_token()
    t = DeviceToken(
        tenant_id=ctx.tenant_id,
        name=body.name,
        token_hash=sha256_hex(raw),
        scopes=["browser:report"],
        created_by=ctx.user.id,
        expires_at=now() + timedelta(days=body.days),
    )
    db.add(t)
    db.flush()
    audit.record(
        db,
        "device_token.create",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="device_token",
        target_id=t.id,
        details={"name": body.name, "days": body.days},
        ip=ctx.ip,
    )
    db.commit()
    # The raw token is shown exactly once; only its hash is stored.
    return {"id": str(t.id), "token": raw, "expires_at": t.expires_at.isoformat(), "scopes": t.scopes}


@router.delete("/api/device-tokens/{token_id}", status_code=204)
def revoke_token(token_id: uuid.UUID, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    t = db.scalar(select(DeviceToken).where(DeviceToken.id == token_id, DeviceToken.tenant_id == ctx.tenant_id))
    if t is None:
        raise HTTPException(404, "找不到資源")
    t.revoked_at = now()
    audit.record(
        db,
        "device_token.revoke",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="device_token",
        target_id=t.id,
        ip=ctx.ip,
    )
    db.commit()


# ----------------------------------------------------------------------------- event intake (extension side)
class ReportedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(min_length=3, max_length=40, pattern=r"^[A-Z0-9-]+$")
    detail: str = Field(default="", max_length=200)  # short, already-redacted hint (e.g. "brand=Microsoft")


class BrowserEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    module: Literal["scamlens", "privacy_shield", "web_agent_shield"]
    site: str = Field(min_length=1, max_length=253, description="registered domain only, never a full URL")
    findings: list[ReportedFinding] = Field(min_length=1, max_length=30)
    counts: dict[str, int] = Field(default_factory=dict, max_length=20)
    client_version: str = Field(default="", max_length=20)


def _resolve(db: Session, authorization: str | None) -> tuple[uuid.UUID, uuid.UUID, list]:
    raw = (authorization or "").removeprefix("Bearer ").strip()
    if not raw.startswith("csdt_"):
        raise HTTPException(401, "裝置權杖無效")
    row = db.execute(
        text("SELECT token_id, token_tenant, token_scopes FROM resolve_device_token(:h)"), {"h": sha256_hex(raw)}
    ).first()
    if row is None:
        raise HTTPException(401, "裝置權杖無效、已過期或已撤銷")
    return row[0], row[1], row[2]


@router.post("/api/browser/events", status_code=201)
def report_event(body: BrowserEventIn, authorization: str | None = Header(None), db: Session = Depends(get_db)):
    token_id, tenant_id, scopes = _resolve(db, authorization)
    if "browser:report" not in scopes:
        raise HTTPException(403, "權杖沒有回報權限")
    site = body.site.lower()
    if not DOMAIN_RE.match(site):
        raise HTTPException(422, "site 必須是網域名稱，不能是完整網址")
    if any(not COUNT_KEY_RE.match(k) or not (0 <= v <= 10_000) for k, v in body.counts.items()):
        raise HTTPException(422, "counts 格式錯誤")
    rules = catalog()
    for f in body.findings:
        spec = rules.get(f.rule_id)
        if spec is None or spec["module"] != body.module:
            raise HTTPException(422, f"未知或不屬於此模組的規則：{f.rule_id}")
    bind_tenant(db, tenant_id)
    since = now() - timedelta(hours=1)
    recent = db.scalar(
        select(func.count())
        .select_from(Analysis)
        .where(
            Analysis.tenant_id == tenant_id,
            Analysis.kind == "browser",
            Analysis.input_meta["device_token_id"].as_string() == str(token_id),
            Analysis.created_at >= since,
        )
    )
    if recent >= MAX_REPORTS_PER_HOUR:
        raise HTTPException(429, "回報次數過多")

    counts_txt = "、".join(f"{k}×{v}" for k, v in sorted(body.counts.items()))
    drafts = []
    for f in body.findings:
        spec = rules[f.rule_id]
        drafts.append(
            FindingDraft(
                rule_id=f.rule_id,
                title=f"[瀏覽器] {spec['title']}",
                description=f"由瀏覽器擴充功能在 {site} 偵測並回報（用戶端判斷，伺服器未重現）。",
                recommendation=spec["recommendation"],
                severity=spec["severity"],
                confidence="possible",  # client-side claim -> always needs human confirmation
                evidence=[
                    EvidenceDraft(
                        observation="inference",
                        source_type="browser_report",
                        tool="cybershield-extension",
                        tool_version=body.client_version or "unknown",
                        rule_id=f.rule_id,
                        location=f"site:{site}",
                        content=f"{site}|{f.rule_id}|{f.detail}",
                        excerpt=f.detail or (counts_txt if body.module == "privacy_shield" else site),
                        detail=f"模組：{body.module}" + (f"；類別計數：{counts_txt}" if counts_txt else ""),
                    )
                ],
                indicators=[("domain", site)] if body.module == "scamlens" else [],
                location_key=f"{site}|{f.rule_id}",
            )
        )
    result = AnalyzerResult(
        findings=drafts,
        limitations=[
            "事件由使用者裝置上的擴充功能判斷後回報，伺服器只收到規則代碼與遮蔽後提示，未取得網頁或輸入內容。"
        ],
        meta={"device_token_id": str(token_id), "module": body.module, "site": site},
    )
    a = persist(
        db,
        tenant_id=tenant_id,
        user_id=None,
        kind="browser",
        module="browser",
        title=f"瀏覽器回報：{site}（{body.module}）",
        input_bytes=f"{site}|{[f.rule_id for f in body.findings]}".encode(),
        result=result,
        asset=None,
        data_origin="authorized_real",
    )
    tok = db.get(DeviceToken, token_id)
    tok.last_used_at = now()
    audit.record(
        db,
        "browser.report",
        tenant_id=tenant_id,
        actor_user_id=None,
        target_type="analysis",
        target_id=a.id,
        details={"device_token_id": str(token_id), "module": body.module, "findings": len(drafts)},
    )
    db.commit()
    return {"analysis_id": str(a.id), "accepted": len(drafts)}


# ----------------------------------------------------------------------------- intel bundle for the extension (ADR-040)
@router.get("/api/browser/intel-bundle")
def intel_bundle(
    authorization: str | None = Header(default=None),
    if_none_match: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Public government open data (165 fraud domains) for the extension's local matching / opt-in blocking.

    Authenticated by a device token only to limit abuse; it contains NO tenant data. The extension never sends
    browsing history: matching happens inside the browser. `sha256` lets the extension detect a truncated or
    corrupted download (it is not a signature; authenticity relies on TLS to the company's own server).
    """
    from fastapi.responses import JSONResponse, Response

    from app.models import IntelDomain, IntelFeed

    _resolve(db, authorization)
    feed = db.get(IntelFeed, "tw165")
    if feed is None:
        raise HTTPException(404, "伺服器尚未匯入 165 情資")
    domains = sorted(db.scalars(select(IntelDomain.domain).where(IntelDomain.feed == "tw165")))
    digest = hashlib.sha256("\n".join(domains).encode()).hexdigest()
    etag = f'"{digest}"'
    if if_none_match == etag:
        return Response(status_code=304, headers={"ETag": etag})
    body = {
        "feed": "tw165",
        "title": feed.title,
        "source_url": feed.source_url,
        "license": feed.license,
        "retrieved_at": feed.retrieved_at.isoformat(),
        "latest_period": feed.latest_period,
        "max_age_days": feed.max_age_days,
        "count": len(domains),
        "sha256": digest,
        "domains": domains,
    }
    return JSONResponse(body, headers={"ETag": etag, "Cache-Control": "no-cache"})
