from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import audit
from app.analyzers.code_scan.tools import tool_inventory
from app.config import get_settings
from app.db import get_db
from app.deps import Ctx, current_ctx, writer
from app.intel import get_intel
from app.models import Analysis, Tenant, now

router = APIRouter(prefix="/api/settings", tags=["settings"])


class TenantSettingsIn(BaseModel):
    federation_opt_in: bool | None = None
    llm_opt_in: bool | None = None


def _real_intel(db: Session) -> dict:
    from app.intel_feeds import feed_status

    feeds = feed_status(db)
    if not feeds:
        return {
            "status": "未匯入",
            "note": "臺灣 165 涉詐網域情資尚未匯入（管理者執行 python -m app.cli intel-refresh）。網址沒有命中不代表安全。",
        }
    f = feeds[0]
    state = "已過期" if f["stale"] else "正常"
    return {
        "status": f"{state}：{f['rows']:,} 個網域，資料至民國 {f['latest_period']}，{f['age_days']} 天前匯入",
        "note": f"{f['title']}｜{f['license']}｜{f['source_url']}",
    }


@router.get("")
def read_settings(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    s = get_settings()
    tenant = db.get(Tenant, ctx.tenant_id)
    intel = get_intel()
    return {
        "tenant": {
            "name": tenant.name,
            "federation_opt_in": tenant.federation_opt_in,
            "llm_opt_in": tenant.llm_opt_in,
            "data_origin": tenant.data_origin,
        },
        "integrations": {
            "llm": {
                "configured": False,
                "status": "未整合",
                "note": "此版本未整合外部 LLM；AI 說明使用確定性範本（ADR-010）。",
            },
            "threat_intel": {
                "adapter": intel.name,
                "version": intel.version,
                "data_origin": "fixture",
                "note": "本地測試情資（保留網域、假套件），非真實 feed；與下方真實情資並存。",
            },
            "real_intel": _real_intel(db),
            "email": {"status": "未整合", "note": "Gmail/Outlook 需 OAuth 最小權限授權，尚未實作。"},
            "line": {"status": "僅支援手動轉傳貼上", "note": "系統無法讀取私人聊天。"},
        },
        "scanners": tool_inventory(),
        "limits": {
            "max_text_bytes": s.max_text_bytes,
            "max_archive_bytes": s.max_archive_bytes,
            "max_archive_members": s.max_archive_members,
            "scan_timeout_seconds": s.scan_timeout_seconds,
        },
        "outbound_network": "預設關閉：分析器不連線、不展開連結、不下載漏洞資料庫。",
    }


@router.patch("")
def update_settings(body: TenantSettingsIn, ctx: Ctx = Depends(writer("owner")), db: Session = Depends(get_db)):
    tenant = db.get(Tenant, ctx.tenant_id)
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(tenant, k, v)
    audit.record(db, "settings.update", tenant_id=ctx.tenant_id, actor_user_id=ctx.user.id, details=changes, ip=ctx.ip)
    db.commit()
    return {"ok": True}


@router.post("/retention/purge")
def purge(days: int = Query(ge=1, le=3650), ctx: Ctx = Depends(writer("owner")), db: Session = Depends(get_db)):
    """Retention policy: delete analyses (and their findings/evidence) older than N days. Audit log is kept."""
    cutoff = now() - timedelta(days=days)
    n = db.scalar(
        select(func.count())
        .select_from(Analysis)
        .where(Analysis.tenant_id == ctx.tenant_id, Analysis.created_at < cutoff)
    )
    db.execute(delete(Analysis).where(Analysis.tenant_id == ctx.tenant_id, Analysis.created_at < cutoff))
    audit.record(
        db,
        "retention.purge",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        details={"days": days, "analyses_deleted": n},
        ip=ctx.ip,
    )
    db.commit()
    return {"analyses_deleted": n}
