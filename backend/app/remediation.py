"""Remediation workflow (ADR-037): turn findings into improvement tasks whose completion is VERIFIED, not ticked.

Verification:
- rescan (code_scan, skill_audit, mcp_audit with an asset): the next analysis of the same asset no longer observes
  the finding while the producing tool ran OK (see findings_service.persist).
- second_person (message/URL, browser events — nothing to rescan): another administrator confirms the handling;
  shown as "人工確認，未經重新掃描驗證".
"""

from sqlalchemy.orm import Session

from app.models import Evidence, Finding, RemediationTask, now
from app.risk import priority_from_rank_key
from app.security import sha256_hex

RESCANNABLE = {"code_scan", "skill_audit", "mcp_audit", "exposure"}
OPEN_STATES = {"todo", "in_progress", "fix_submitted", "verification_failed"}
CLOSED_STATES = {"verified", "risk_accepted", "false_positive"}


def method_for(f: Finding) -> str:
    if f.source_module == "exposure" and not any(e.source_type == "exposure_scan" for e in f.evidence):
        return "second_person"  # ADR-045: a vulnerability list's silence is not proof; a person confirms
    return "rescan" if f.source_module in RESCANNABLE and f.asset_id else "second_person"


def priority_for(f: Finding) -> str:
    """Initial task priority = the finding's priority as the findings API shows it (P1-1, 2026-11-30)."""
    return priority_from_rank_key(f.rank_key)


MODULE_STEPS = {
    "message_url": [
        "不要點擊訊息中的連結、不要回覆或依指示付款",
        "刪除或檢舉此訊息，並提醒可能收到相同訊息的同仁",
        "若有人已點擊或輸入資料：立即變更該帳號密碼並通知 IT",
    ],
    "browser": [
        "確認回報的網頁或輸入內容是否屬實",
        "若已在可疑頁面輸入資料：立即變更密碼並通知 IT",
    ],
    "code_scan": [
        "依建議修正程式碼、移除秘密或升級套件",
        "若秘密曾進入版本紀錄：撤銷並更換該秘密",
        "確認修正已進入要部署的版本",
    ],
    "skill_audit": ["依建議移除或修改有風險的指令與權限", "確認團隊使用的是修改後的版本"],
    "mcp_audit": ["依建議修改 MCP 設定（鎖定版本、縮小權限、移除明文秘密）", "確認團隊電腦上的設定已同步更新"],
    "exposure": [
        "確認此服務或系統是否仍需要對外（詢問使用者與維護廠商）",
        "依建議處理：不需要就關閉轉送；需要則改為 VPN 後使用或限制來源，並更新到修補版本",
        "記錄變更內容與時間；若由外包廠商處理，請廠商書面回覆處理方式",
    ],
}


def default_steps(f: Finding, method: str) -> list[dict]:
    texts = MODULE_STEPS.get(f.source_module, ["依發現事項頁面的「建議」處理"])
    steps = [{"text": t, "done": False} for t in texts]
    if method == "second_person" and f.source_module == "exposure":
        steps.append(
            {"text": "取得複測報告後提交說明，由另一位管理者對照報告確認（清單未再列出不會自動結案）", "done": False}
        )
        return steps
    if method == "rescan" and f.source_module == "exposure":
        steps.append(
            {
                "text": "修正後，匯入同一工具的新 nmap 報告；報告明確回報此連接埠為 closed 時，系統才會自動標記為已驗證",
                "done": False,
            }
        )
    elif method == "rescan":
        steps.append({"text": "修正後，對同一資產重新掃描；未再偵測到時系統會自動標記為已驗證", "done": False})
    else:
        steps.append({"text": "處理完成後提交說明，由另一位管理者確認", "done": False})
    return steps


def on_rescan_absent(db: Session, f: Finding, analysis_id, closed_port: bool = False) -> None:
    """Called when a rescan verified the finding (finding already marked remediated).

    closed_port (exposure, V3.1 IR-02): the evidence is a new nmap report that saw the port closed, NOT "no longer
    detected"; the note says so and states what it does not prove.
    """
    t = db.query(RemediationTask).filter_by(finding_id=f.id).one_or_none()
    if t is None or t.status in ("risk_accepted", "false_positive", "verified"):
        return
    t.status, t.verified_at, t.verified_by = "verified", now(), None
    t.verification_analysis_id = analysis_id
    t.verification_note = (
        "新匯入的 nmap 報告回報此連接埠為 closed（連線被拒絕）；只代表該次掃描觀測，不代表底層弱點已修補或主機整體安全。"
        if closed_port
        else "重新掃描同一資產未再偵測到，且相關工具本次正常執行。"
    )


def verification_basis(t: RemediationTask) -> str | None:
    """How a verified task was closed (V3.1 IR-02): never shown as one undifferentiated "verified"."""
    if t.status != "verified":
        return None
    if t.verified_by is None:
        return "scan_observation"
    return "self_attested" if t.self_attested else "second_person"


BASIS_ZH = {
    "scan_observation": "掃描觀測：系統依新報告或重新掃描驗證",
    "second_person": "人工確認：由另一位管理者確認（未經掃描驗證）",
    "self_attested": "自我確認：單人企業冷卻期後由本人確認（未經獨立驗證，也未經掃描驗證）",
}


def on_rescan_present(db: Session, f: Finding, analysis_id) -> None:
    """Called when a rescan still observes the finding: a submitted fix did not work."""
    t = db.query(RemediationTask).filter_by(finding_id=f.id).one_or_none()
    if t is None or t.status != "fix_submitted":
        return
    t.status = "verification_failed"
    t.verification_analysis_id = analysis_id
    t.verification_note = "已提交修補，但重新掃描仍偵測到此問題。"


def attestation_evidence(f: Finding, t: RemediationTask, verifier_name: str, self_attested: bool = False) -> Evidence:
    return Evidence(
        tenant_id=f.tenant_id,
        observation="fact",  # the fact recorded is "a second person attested", not that the issue is gone
        source_type="manual",
        tool="cybershield-remediation",
        tool_version="0.1.0",
        rule_id=f.rule_id,
        location=f"task:{t.id}",
        content_sha256=sha256_hex(f"attest|{t.id}|{t.verified_at}"),
        redacted_excerpt=(
            f"由 {verifier_name} 自我確認已處置（單人企業，冷卻期後；未經獨立驗證，也未經重新掃描）"
            if self_attested
            else f"由 {verifier_name} 確認已處置（人工確認，未經重新掃描驗證）"
        ),
        detail=(t.verification_note or "")[:1000],
        data_origin=f.data_origin,
    )


def expire_risk_acceptances(db: Session, tenant_id) -> int:
    """ADR-041: an accepted risk past its review date goes back to the to-do list (finding reopened, audited)."""
    from datetime import date

    from sqlalchemy import select

    from app import audit

    n = 0
    due = db.scalars(
        select(RemediationTask).where(
            RemediationTask.tenant_id == tenant_id,
            RemediationTask.status == "risk_accepted",
            RemediationTask.risk_until < date.today(),
        )
    ).all()
    for t in due:
        f = db.get(Finding, t.finding_id)
        t.status, t.updated_at = "todo", now()
        t.verification_note = f"接受風險已於 {t.risk_until} 到期，自動重新開啟，請重新評估。"
        if f is not None:
            f.status = "open"
        audit.record(db, "task.risk_expired", tenant_id=tenant_id, actor_user_id=None, target_type="remediation_task",
                     target_id=t.id, details={"until": t.risk_until.isoformat() if t.risk_until else None})  # fmt: skip
        n += 1
    return n


def on_regression(db: Session, f: Finding, analysis_id) -> None:
    """A finding verified as fixed is observed again: reopen it instead of creating a duplicate (ADR-041)."""
    f.status = "open"
    t = db.query(RemediationTask).filter_by(finding_id=f.id).one_or_none()
    if t is not None:
        t.status, t.updated_at = "verification_failed", now()
        t.verification_analysis_id = analysis_id
        t.verification_note = "已驗證修補後，之後的掃描再次偵測到此問題（回歸），請重新處理。"
        t.verified_at, t.verified_by, t.self_attested = None, None, False
