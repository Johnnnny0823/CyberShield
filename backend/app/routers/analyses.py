"""Submission endpoints for analyzers: message/URL, Skill, MCP, SARIF import, code scan."""

import json
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.analyzers import mcp_audit, skill_audit
from app.analyzers.archive import UnsafeArchive, read_zip, single_text
from app.analyzers.code_scan.sarif import parse_sarif
from app.analyzers.code_scan.tools import ADAPTERS
from app.analyzers.exposure.nmap_xml import TOOL as NMAP_TOOL
from app.analyzers.exposure.nmap_xml import parse_nmap_xml
from app.analyzers.exposure.scope import _TOKEN, Scope, location_of
from app.analyzers.exposure.vuln_table import parse_vuln_table
from app.analyzers.message_url import analyze_message
from app.config import get_settings
from app.db import get_db
from app.deps import Ctx, current_ctx, not_found, writer
from app.findings_service import persist
from app.intel_feeds import enrich
from app.models import Analysis, Finding, ScanJob
from app.routers.assets import get_asset
from app.routers.findings import finding_brief
from app.security import sha256_hex

router = APIRouter(prefix="/api/analyses", tags=["analyses"])
Origin = Literal["authorized_real", "synthetic", "fixture", "demo"]


class MessageIn(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)
    sender: str = Field(default="", max_length=320)
    channel: Literal["email", "line", "sms", "other"] = "other"
    asset_id: uuid.UUID | None = None
    data_origin: Origin = "authorized_real"


class McpIn(BaseModel):
    config_json: str = Field(default="", max_length=1_000_000)
    tools_json: str = Field(default="", max_length=1_000_000)
    asset_id: uuid.UUID | None = None
    data_origin: Origin = "authorized_real"


def analysis_dict(db: Session, a: Analysis, with_findings: bool = True) -> dict:
    out = {
        "id": str(a.id),
        "kind": a.kind,
        "title": a.title,
        "status": a.status,
        "summary": a.summary,
        "input_meta": a.input_meta,
        "asset_id": str(a.asset_id) if a.asset_id else None,
        "input_sha256": a.input_sha256,
        "data_origin": a.data_origin,
        "created_at": a.created_at.isoformat(),
    }
    if with_findings:
        fs = db.scalars(select(Finding).where(Finding.analysis_id == a.id).order_by(Finding.rank_key.desc())).all()
        out["findings"] = [finding_brief(f) for f in fs]
    if a.kind == "code_scan":
        job = db.scalar(select(ScanJob).where(ScanJob.analysis_id == a.id))
        if job:
            out["job"] = {
                "id": str(job.id),
                "status": job.status,
                "tool_status": job.tool_status,
                "error": job.error,
                "tools": job.tools,
            }
    return out


def _asset(db, ctx, asset_id):
    return get_asset(db, ctx, asset_id) if asset_id else None


@router.get("")
def list_analyses(kind: str | None = None, ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    q = select(Analysis).where(Analysis.tenant_id == ctx.tenant_id)
    if kind:
        q = q.where(Analysis.kind == kind)
    rows = db.scalars(q.order_by(Analysis.created_at.desc()).limit(200)).all()
    return [analysis_dict(db, a, with_findings=False) for a in rows]


@router.get("/{analysis_id}")
def read_analysis(analysis_id: uuid.UUID, ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    a = db.scalar(select(Analysis).where(Analysis.id == analysis_id, Analysis.tenant_id == ctx.tenant_id))
    if a is None:
        raise not_found()
    return analysis_dict(db, a)


@router.post("/message", status_code=201)
def submit_message(body: MessageIn, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)):
    asset = _asset(db, ctx, body.asset_id)
    result = enrich(db, analyze_message(body.text, body.sender, body.channel))  # + real intel (ADR-038)
    a = persist(
        db,
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        kind="message",
        module="message_url",
        title=f"訊息檢查（{body.channel}）",
        input_bytes=body.text.encode(),
        result=result,
        asset=asset,
        data_origin=body.data_origin,
    )
    audit.record(
        db,
        "analysis.message",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="analysis",
        target_id=a.id,
        details={"findings": len(result.findings)},
        ip=ctx.ip,
    )
    db.commit()
    return analysis_dict(db, a)


@router.post("/skill", status_code=201)
async def submit_skill(
    file: UploadFile = File(...),
    asset_id: uuid.UUID | None = Form(None),
    data_origin: Origin = Form("authorized_real"),
    ctx: Ctx = Depends(writer("analyst")),
    db: Session = Depends(get_db),
):
    limit = get_settings().max_archive_bytes
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, "檔案過大")
    name = (file.filename or "SKILL.md").replace("\\", "/").rsplit("/", 1)[-1]
    try:
        bundle = read_zip(data) if name.lower().endswith(".zip") else single_text(name, data)
    except UnsafeArchive as e:
        audit.record(
            db,
            "analysis.skill_rejected",
            tenant_id=ctx.tenant_id,
            actor_user_id=ctx.user.id,
            details={"reason": str(e)},
            ip=ctx.ip,
        )
        db.commit()
        raise HTTPException(422, str(e)) from e
    asset = _asset(db, ctx, asset_id)
    result = skill_audit.audit_bundle(bundle)
    skill_name = result.meta.get("skill_name")
    if skill_name:  # version comparison with the latest earlier audit of the same Skill name
        prev = db.scalar(
            select(Analysis)
            .where(
                Analysis.tenant_id == ctx.tenant_id,
                Analysis.kind == "skill",
                Analysis.input_meta["skill_name"].as_string() == skill_name,
            )
            .order_by(Analysis.created_at.desc())
            .limit(1)
        )
        if prev is not None:
            prev_rules = set(db.scalars(select(Finding.rule_id).where(Finding.analysis_id == prev.id)).all())
            result.meta["diff"] = {
                "previous_analysis_id": str(prev.id),
                **skill_audit.diff_versions(
                    prev.input_meta, prev_rules, result.meta, {f.rule_id for f in result.findings}
                ),
            }
    a = persist(
        db,
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        kind="skill",
        module="skill_audit",
        title=f"Skill 稽核：{skill_name or name}",
        input_bytes=data,
        result=result,
        asset=asset,
        data_origin=data_origin,
    )
    audit.record(
        db,
        "analysis.skill",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="analysis",
        target_id=a.id,
        details={"findings": len(result.findings)},
        ip=ctx.ip,
    )
    db.commit()
    return analysis_dict(db, a)


@router.post("/mcp", status_code=201)
def submit_mcp(body: McpIn, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)):
    if not body.config_json.strip() and not body.tools_json.strip():
        raise HTTPException(422, "請提供 MCP 設定或工具清單")
    asset = _asset(db, ctx, body.asset_id)
    result, redacted = mcp_audit.audit(body.config_json, body.tools_json)
    result.meta["redacted_config"] = redacted
    a = persist(
        db,
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        kind="mcp",
        module="mcp_audit",
        title=f"MCP 稽核（{len(result.meta.get('servers', []))} 個伺服器、{result.meta.get('tool_count', 0)} 個工具）",
        input_bytes=(body.config_json + body.tools_json).encode(),
        result=result,
        asset=asset,
        data_origin=body.data_origin,
    )
    audit.record(
        db,
        "analysis.mcp",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="analysis",
        target_id=a.id,
        details={"findings": len(result.findings)},
        ip=ctx.ip,
    )
    db.commit()
    return analysis_dict(db, a)


@router.post("/sarif", status_code=201)
async def import_sarif(
    file: UploadFile = File(...),
    asset_id: uuid.UUID = Form(...),
    data_origin: Origin = Form("authorized_real"),
    ctx: Ctx = Depends(writer("analyst")),
    db: Session = Depends(get_db),
):
    asset = get_asset(db, ctx, asset_id)
    limit = get_settings().max_archive_bytes
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, "檔案過大")
    try:
        result = parse_sarif(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise HTTPException(422, f"SARIF 解析失敗：{e}") from e
    a = persist(
        db,
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        kind="sarif_import",
        module="code_scan",
        title=f"SARIF 匯入：{', '.join(result.meta['tools'])}",
        input_bytes=data,
        result=result,
        asset=asset,
        data_origin=data_origin,
    )
    audit.record(
        db,
        "analysis.sarif",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="analysis",
        target_id=a.id,
        details={"findings": len(result.findings)},
        ip=ctx.ip,
    )
    db.commit()
    return analysis_dict(db, a)


@router.post("/exposure-import", status_code=201)
async def import_exposure_report(
    file: UploadFile = File(...),
    asset_id: uuid.UUID = Form(...),
    report_format: Literal["nmap_xml", "vuln_table"] = Form(...),
    source_tool: str = Form("", max_length=80),
    tool_version: str = Form("", max_length=80),
    covered_hosts: str = Form("", max_length=20_000),
    data_origin: Origin = Form("authorized_real"),
    ctx: Ctx = Depends(writer("analyst")),
    db: Session = Depends(get_db),
):
    """ADR-045: import an exposure/vulnerability report the user already has. Never scans.

    Only hosts inside the asset's recorded authorization scope are imported; the rest are counted and dropped.
    `covered_hosts` lets a retest list declare hosts it examined that no longer have any finding.
    """
    asset = get_asset(db, ctx, asset_id)
    if not asset.authorized:
        raise HTTPException(403, "此資產尚未記錄授權，不可匯入（請由管理者於資產頁完成授權）")
    scope = Scope(asset.authorization_scope)
    if scope.empty:
        raise HTTPException(
            422,
            "授權範圍沒有可辨識的 IP、網段或主機名稱；請由管理者在資產授權範圍填入，例如 203.0.113.0/28、erp.example.com",
        )
    if report_format == "vuln_table" and not source_tool.strip():
        raise HTTPException(422, "請填寫報告來源（例如廠商名稱或工具名稱），複測時需使用相同名稱才能比對")
    if report_format == "vuln_table" and source_tool.strip().lower() == NMAP_TOOL:
        # V3.1 IR-01: "nmap" names nmap XML evidence; a list under that name must never pass for a scan result.
        raise HTTPException(
            422, "「nmap」保留給 nmap XML 報告；弱點清單請填寫實際提供清單的廠商或工具名稱（例如「某資安廠商」）"
        )
    limit = get_settings().max_archive_bytes
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, "檔案過大")
    try:
        if report_format == "nmap_xml":
            result = parse_nmap_xml(data, scope)
        else:
            result = parse_vuln_table(data, scope, source_tool.strip(), tool_version.strip())
    except ValueError as e:
        raise HTTPException(422, f"報告解析失敗：{e}") from e
    earlier = db.scalars(
        select(Analysis).where(
            Analysis.tenant_id == ctx.tenant_id, Analysis.asset_id == asset.id, Analysis.kind == "exposure_import"
        )
    ).all()
    # Re-importing the same file, or an older nmap run after a newer one, would reopen fixed items as regressions.
    # Same source = same report format AND same tool/vendor name (V3.1 IR-01): formats never stand in for each other.
    same_source = [
        a
        for a in earlier
        if set((a.summary or {}).get("tool_status") or {}) == set(result.tool_status)
        and (a.input_meta or {}).get("format", report_format) == report_format
    ]
    if any(a.input_sha256 == sha256_hex(data) for a in same_source):
        raise HTTPException(409, "同一來源的這份報告已經匯入過此資產")
    start = result.meta.get("scan_start_epoch")
    newer = [(a.input_meta or {}).get("scan_start_epoch") for a in same_source]
    if start and any(t and t > start for t in newer):
        raise HTTPException(409, "這份 nmap 報告的掃描時間早於已匯入的報告；舊報告會讓已修補項目被誤判為重新出現")
    if report_format == "nmap_xml":
        # V3.1 IR-03: closed ports only count when this run is known to come after every earlier run of the source.
        why = None
        if not result.meta.get("run_complete", True):
            why = "這份 nmap 掃描未正常完成，closed 結果不用於判定修補"
        elif not start:
            why = "這份 nmap 報告沒有記錄掃描時間，無法確認與先前報告的先後順序"
        elif any(not t for t in newer):
            why = "先前匯入的同來源 nmap 報告沒有記錄掃描時間，無法確認觀測先後順序"
        elif any(t == start for t in newer):
            why = "這份 nmap 報告與先前報告的掃描時間相同，無法確認觀測先後順序"
        if why:
            result.meta["coverage"]["closed"] = {}
            result.meta["closed_withheld"] = why
            result.limitations.insert(0, f"{why}；本次不會將任何項目標記為已驗證修補。")
    extra = [location_of(h) for h in _TOKEN.findall(covered_hosts) if scope.contains(h)]
    cov = result.meta["coverage"]
    cov["hosts"] = list(dict.fromkeys([*cov["hosts"], *extra]))
    a = persist(
        db,
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        kind="exposure_import",
        module="exposure",
        title=f"曝險報告匯入：{', '.join(result.meta['tools'])}",
        input_bytes=data,
        result=result,
        asset=asset,
        data_origin=data_origin,
    )
    audit.record(
        db,
        "analysis.exposure_import",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="analysis",
        target_id=a.id,
        details={
            "format": report_format,
            "findings": len(result.findings),
            "out_of_scope": result.meta["out_of_scope_count"],
        },
        ip=ctx.ip,
    )
    db.commit()
    return analysis_dict(db, a)


@router.post("/code-scan", status_code=202)
async def submit_code_scan(
    asset_id: uuid.UUID = Form(...),
    tools: str = Form("[]"),
    file: UploadFile | None = File(None),
    data_origin: Origin = Form("authorized_real"),
    ctx: Ctx = Depends(writer("analyst")),
    db: Session = Depends(get_db),
):
    asset = get_asset(db, ctx, asset_id)
    if not asset.authorized:
        raise HTTPException(403, "此資產尚未記錄授權，不可掃描（請由管理者於資產頁完成授權）")
    try:
        wanted = [t for t in json.loads(tools) if t in ADAPTERS]
    except (json.JSONDecodeError, TypeError) as e:
        raise HTTPException(422, "tools 格式錯誤") from e
    payload, source = None, "workspace"
    if file is not None:
        limit = get_settings().max_archive_bytes
        payload = await file.read(limit + 1)
        if len(payload) > limit:
            raise HTTPException(413, "檔案過大")
        try:
            read_zip(payload)  # validate early; the worker validates again
        except UnsafeArchive as e:
            raise HTTPException(422, str(e)) from e
        source = "archive"
    elif not asset.workspace_path:
        raise HTTPException(422, "請上傳 zip 或為資產設定已授權的工作區路徑")
    a = Analysis(
        tenant_id=ctx.tenant_id,
        kind="code_scan",
        asset_id=asset.id,
        title=f"程式碼掃描：{asset.name}",
        input_sha256=sha256_hex(payload or asset.workspace_path.encode()),
        created_by=ctx.user.id,
        status="queued",
        data_origin=data_origin,
        summary={"level": "pending", "finding_count": 0, "limitations": []},
    )
    db.add(a)
    db.flush()
    job = ScanJob(
        tenant_id=ctx.tenant_id, analysis_id=a.id, asset_id=asset.id, tools=wanted, source=source, payload=payload
    )
    db.add(job)
    audit.record(
        db,
        "scan.queued",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="analysis",
        target_id=a.id,
        details={"tools": wanted, "source": source},
        ip=ctx.ip,
    )
    db.commit()
    return analysis_dict(db, a)
