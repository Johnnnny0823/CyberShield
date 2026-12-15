"""Before/after exposure report for one asset (ADR-045).

Mirrors what Taiwanese scan contracts ask of a retest report: summary, still-open list, newly found list,
verified-fixed list, false-positive list (with reason) and exclusion/accepted-risk list (with reason and review
date), plus a vendor follow-up list. Read-only; every export is audited and watermarked.
"""

import ipaddress
import re
import uuid
from datetime import date

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import audit
from app.analyzers.exposure.scope import closed_port_observed
from app.db import get_db
from app.deps import Ctx, require_role
from app.models import Analysis, Finding, GraphEdge, RemediationTask, Tenant, now
from app.risk import priority_from_rank_key
from app.routers.assets import get_asset
from app.routers.tasks import STATUS_ZH

router = APIRouter(prefix="/api/assets", tags=["reports"])
_IPV4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})\b")
# Internal ranges only (RFC 1918, CGNAT, loopback, link-local). ipaddress.is_private also covers documentation and
# other reserved ranges, which would hide public-looking addresses in reports.
_INTERNAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16")
]


def mask_private(text: str) -> str:
    """Hide the last octet of private (internal) IPv4 addresses; public addresses stay as reported."""

    def sub(m: re.Match) -> str:
        try:
            ip = ipaddress.ip_address(m.group(0))
            return f"{m.group(1)}.x" if any(ip in n for n in _INTERNAL) else m.group(0)
        except ValueError:
            return m.group(0)

    return _IPV4.sub(sub, text or "")


KIND_ZH = {"exposure": "曝險", "vulnerability": "弱點", "misconfiguration": "設定缺失", "observation": "觀察"}
STATE_ZH = {
    "verified_fixed": "已驗證修補",
    "pending": "待確認",
    "not_retested": "未複測",
    "conflict": "證據衝突",
    "still_open": "未修補",
    "new": "本次新發現",
    "undetermined": "無法判定",
    "manually_confirmed": "人工確認處置（未經掃描驗證）",
    "false_positive": "誤判",
    "accepted_risk": "接受風險",
}


def _source_of(f: Finding) -> str:
    ev = next((e for e in f.evidence if e.source_type in ("exposure_scan", "vuln_report")), None)
    return ev.tool if ev else "unknown"


_FORMAT_OF = {"exposure_scan": "nmap_xml", "vuln_report": "vuln_table"}


def _source_key(f: Finding) -> str:
    """Report format + tool/vendor name (V3.1 IR-01): a vendor list never shares a source with an nmap scan."""
    ev = next((e for e in f.evidence if e.source_type in _FORMAT_OF), None)
    return f"{_FORMAT_OF[ev.source_type]}:{ev.tool}" if ev else "unknown"


def _run_key(a: Analysis) -> str:
    tools = ",".join(sorted(((a.summary or {}).get("tool_status") or {}).keys())) or "unknown"
    return f"{(a.input_meta or {}).get('format') or 'unknown'}:{tools}"


def _closure(f: Finding, t: RemediationTask | None) -> str | None:
    """What a "remediated" status rests on (V3.1 IR-02): scan | second_person | self_attested | None (insufficient)."""
    if any(e.source_type == "rescan" for e in f.evidence) and any(e.source_type == "exposure_scan" for e in f.evidence):
        return "scan"  # an nmap report saw the port closed (vendor-list items are never closed by a rescan)
    if t is not None and t.status == "verified" and t.verified_by is not None:
        return "self_attested" if t.self_attested else "second_person"
    if any(e.source_type == "manual" for e in f.evidence):
        return "second_person"
    return None


def _location_of(f: Finding) -> str:
    ev = next((e for e in f.evidence if e.source_type in ("exposure_scan", "vuln_report")), None)
    return ev.location if ev else ""


def _item(f: Finding, t: RemediationTask | None, mask: bool, state: str = "", reason: str = "") -> dict:
    m = mask_private if mask else (lambda s: s)
    return {
        "id": str(f.id),
        "state": state,
        "state_zh": STATE_ZH.get(state, ""),
        "state_reason": reason,
        "kind": f.category,
        "kind_zh": KIND_ZH.get(f.category, f.category),
        "source": _source_of(f),
        "title": m(f.title),
        "rule_id": f.rule_id,
        "severity": f.severity,
        "priority": priority_from_rank_key(f.rank_key),
        "status": f.status,
        "recommendation": f.recommendation,
        "first_seen": f.created_at.date().isoformat(),
        "task": (
            {
                "status": t.status,
                "status_zh": STATUS_ZH[t.status],
                "due_date": t.due_date.isoformat() if t.due_date else None,
                "overdue": bool(t.due_date and t.due_date < date.today() and t.status not in ("verified",)),
                "external_owner": t.external_owner or None,
                "external_contact": t.external_contact or None,
                "fix_note": t.fix_note,
                "reason": t.risk_reason if t.status == "risk_accepted" else t.verification_note,
                "risk_until": t.risk_until.isoformat() if t.risk_until else None,
            }
            if t
            else None
        ),
    }


def _ports_limited(ports: dict | None) -> bool:
    """True unless every scanned protocol covers all of 1-65535 (a full nmap -p- scan is not "partial")."""
    if not ports:
        return False
    for ranges in ports.values():
        covered_to = 0
        for lo, hi in sorted((int(lo), int(hi)) for lo, hi in ranges):
            if lo > covered_to + 1:
                return True
            covered_to = max(covered_to, hi)
        if covered_to < 65535:
            return True
    return False


def _analysis(a: Analysis | None) -> dict | None:
    if a is None:
        return None
    meta = a.input_meta or {}
    cov = meta.get("coverage") or {}
    return {
        "id": str(a.id),
        "created_at": a.created_at.isoformat(),
        "tools": meta.get("tools", []),
        "format": meta.get("format"),
        "scan_started": meta.get("scan_started") or None,
        "hosts_covered": len(cov.get("hosts") or []),
        "ports_limited": _ports_limited(cov.get("ports")),
        "out_of_scope_count": meta.get("out_of_scope_count", 0),
        "finding_count": (a.summary or {}).get("finding_count", 0),
        "data_origin": a.data_origin,
    }


@router.get("/{asset_id}/exposure-report")
def exposure_report(
    asset_id: uuid.UUID,
    mask: bool = True,
    ctx: Ctx = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    asset = get_asset(db, ctx, asset_id)
    imports = db.scalars(
        select(Analysis)
        .where(Analysis.tenant_id == ctx.tenant_id, Analysis.asset_id == asset.id, Analysis.kind == "exposure_import")
        .order_by(Analysis.created_at.desc())
    ).all()
    latest = imports[0] if imports else None
    # Each report source (tool / vendor name) is compared with its own previous report: an nmap rescan and a vendor
    # retest list answer different questions, and the most recent import alone would hide the other's changes.
    by_source: dict[str, list[Analysis]] = {}
    for a in imports:
        by_source.setdefault(_run_key(a), []).append(a)
    findings = db.scalars(
        select(Finding)
        .options(selectinload(Finding.evidence))
        .where(Finding.tenant_id == ctx.tenant_id, Finding.asset_id == asset.id, Finding.source_module == "exposure")
    ).all()
    tasks = {
        t.finding_id: t
        for t in db.scalars(
            select(RemediationTask).where(RemediationTask.finding_id.in_([f.id for f in findings] or [uuid.uuid4()]))
        ).all()
    }
    latest_rel: dict[str, dict[str, set[str]]] = {}  # source -> finding id -> relations from that source's latest
    for key, runs in by_source.items():
        rels: dict[str, set[str]] = {}
        for e in db.scalars(
            select(GraphEdge).where(
                GraphEdge.tenant_id == ctx.tenant_id,
                GraphEdge.src_type == "analysis",
                GraphEdge.src_id == str(runs[0].id),
                GraphEdge.dst_type == "finding",
            )
        ).all():
            rels.setdefault(e.dst_id, set()).add(e.relation)
        latest_rel[key] = rels

    def classify(f: Finding) -> tuple[str, str]:
        """One state per finding (ADR-045 review). Absence is only "verified" for scanned service exposure."""
        if f.status == "false_positive":
            return "false_positive", ""
        if f.status == "accepted_risk":
            return "accepted_risk", ""
        src = _source_key(f)
        runs = by_source.get(src, [])
        rel = latest_rel.get(src, {}).get(str(f.id), set())
        latest_meta = (runs[0].input_meta or {}) if runs else {}
        if f.status == "remediated":
            basis = _closure(f, tasks.get(f.id))
            if basis == "second_person":
                return "manually_confirmed", "由另一位管理者人工確認處置；未經掃描驗證"
            if basis == "self_attested":
                return "manually_confirmed", "單人企業冷卻期後由本人自我確認；未經獨立驗證，也未經掃描驗證"
            if basis is None:
                return "undetermined", "標記為已處置，但沒有掃描觀測或人工確認紀錄（證據不足）"
            if "verified_absent" in rel or closed_port_observed(latest_meta.get("coverage"), _location_of(f)):
                return "verified_fixed", "verified_absent" if "verified_absent" in rel else "earlier"
            # V3.1 IR-03: an earlier closed observation is history; the latest report of the source did not see it
            return (
                "undetermined",
                "曾有較早的 nmap 報告回報此連接埠為 closed；最新的同來源報告沒有回報 closed，目前狀態無法判定",
            )
        if any(e.source_type == "reconcile" for e in f.evidence) and f.status == "needs_confirmation":
            return "pending", "可能與既有項目相同，待人工對應"
        if "reconcile_pending" in rel:
            return "pending", "新報告中可能以不同欄位出現，待人工對應"
        if "absent_unconfirmed" in rel:
            return "pending", "同來源複測未再列出，但無法確認該檢查項目已執行"
        if "reobserved" in rel:
            return "still_open", "同來源複測仍列出"
        if "produced" in rel:
            return ("new", "") if len(runs) > 1 else ("not_retested", "此來源只有一份報告")
        if len(runs) > 1:
            if latest_meta.get("closed_withheld") and any(e.source_type == "exposure_scan" for e in f.evidence):
                return "undetermined", latest_meta["closed_withheld"]
            if any(e.source_type == "exposure_scan" for e in f.evidence):
                return "undetermined", "同來源較新的 nmap 報告沒有回報此連接埠為 closed（未掃描、被過濾或主機無回應）"
            return "undetermined", "同來源較新的報告沒有涵蓋此主機"
        return "not_retested", ""

    states = {f.id: classify(f) for f in findings}
    # Conflict only when two sources describe the SAME security property: same rule id at the same location.
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.rule_id, _location_of(f)), []).append(f)
    for members in groups.values():
        if len({_source_key(f) for f in members}) < 2:
            continue
        kinds = {states[f.id][0] for f in members}
        if kinds & {"still_open", "new"} and kinds & {"verified_fixed", "pending", "manually_confirmed"}:
            for f in members:
                states[f.id] = ("conflict", "不同來源對同一檢查項目的結論不一致")

    rank = sorted(findings, key=lambda f: f.rank_key or "", reverse=True)
    order = ["new", "still_open", "conflict", "pending", "undetermined", "not_retested"]
    order += ["manually_confirmed", "verified_fixed"]
    order += ["false_positive", "accepted_risk"]
    sections: dict[str, list[dict]] = {k: [] for k in order}
    for f in rank:
        st, reason = states[f.id]
        sections[st].append(_item(f, tasks.get(f.id), mask, st, reason))
    fixed_now = [i for i in sections["verified_fixed"] if i["state_reason"] == "verified_absent"]
    unresolved = [i for k in order[:6] for i in sections[k]]
    vendors: dict[str, list[dict]] = {}
    for it in unresolved:
        if it["task"] and it["task"]["external_owner"]:
            vendors.setdefault(it["task"]["external_owner"], []).append(it)

    tenant = db.get(Tenant, ctx.tenant_id)
    generated = now()
    audit.record(
        db,
        "report.exposure",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="asset",
        target_id=asset.id,
        details={"masked": mask, "findings": len(findings)},
        ip=ctx.ip,
    )
    db.commit()
    return {
        "asset": {"id": str(asset.id), "name": asset.name, "authorization_scope": asset.authorization_scope},
        "latest": _analysis(latest),
        "sources": [
            {"latest": _analysis(r[0]), "previous": _analysis(r[1] if len(r) > 1 else None)} for r in by_source.values()
        ],
        "import_count": len(imports),
        "summary": {
            **{k: len(v) for k, v in sections.items()},
            "fixed_now": len(fixed_now),
            "unresolved": len(unresolved),
            "overdue": sum(1 for it in unresolved if it["task"] and it["task"]["overdue"]),
            "total": len(findings),
        },
        "state_labels": STATE_ZH,
        "sections": sections,
        "vendors": [{"name": k, "contact": v[0]["task"]["external_contact"], "items": v} for k, v in vendors.items()],
        "limitations": [
            "本報告只整理匯入的報告內容；系統沒有執行掃描。",
            "「已驗證修補」只用於 nmap 服務曝險：較新的 nmap 報告明確回報該連接埠為 closed（連線被拒絕）。"
            "filtered、無回應、主機離線或未掃描都不算；這只代表該次觀測時服務不再開放，不代表底層弱點已修補或主機整體安全。",
            "弱點清單未再列出的項目列為「待確認」：無法得知該檢查項目在複測時確實執行，需人工確認。",
            "「人工確認處置」是管理者的確認紀錄（另一位管理者，或單人企業冷卻期後的自我確認），不是掃描觀測，與「已驗證修補」分開列出。",
            "nmap 報告沒有記錄掃描位置；缺少掃描時間、先後順序無法確認或掃描未正常完成時，不會自動判定修補。"
            "較早的 closed 結果若未在最新同來源報告中再次出現，列為「無法判定」。",
            "nmap 的服務曝險證據不能證明特定弱點（CVE）已修補或仍存在；不同來源只有在同一檢查項目、同一位置時才比對衝突。",
            "報告未涵蓋的主機與連接埠，狀態不明。",
            (
                "內部 IP 位址末段已遮蔽；這不是完整去識別化：公開 IP、主機名稱、弱點細節與廠商名稱仍可識別企業與系統。"
                if mask
                else "本報告未遮蔽任何位址，請妥善保管。"
            ),
        ],
        "watermark": {
            "tenant": tenant.name if tenant else "",
            "exported_by": ctx.user.email,
            "generated_at": generated.isoformat(),
            "data_origin": latest.data_origin if latest else None,
        },
    }
