"""Remediation workflow (ADR-037): turn findings into improvement tasks whose completion is VERIFIED, not ticked.

Verification:
- rescan (code_scan, skill_audit, mcp_audit with an asset): the next analysis of the same asset no longer observes
  the finding while the producing tool ran OK (see findings_service.persist).
- second_person (message/URL, browser events — nothing to rescan): another administrator confirms the handling;
  shown as "人工確認，未經重新掃描驗證".
"""

import re

from sqlalchemy.orm import Session

from app.models import Evidence, Finding, RemediationTask, now
from app.security import sha256_hex

RESCANNABLE = {"code_scan", "skill_audit", "mcp_audit"}
OPEN_STATES = {"todo", "in_progress", "fix_submitted", "verification_failed"}
CLOSED_STATES = {"verified", "risk_accepted", "false_positive"}


def method_for(f: Finding) -> str:
    return "rescan" if f.source_module in RESCANNABLE and f.asset_id else "second_person"


def priority_for(f: Finding) -> str:
    m = re.match(r"P([1-5])", f.rank_key or "")
    return f"P{m.group(1)}" if m else "P3"


def default_steps(f: Finding, method: str) -> list[dict]:
    parts = [p.strip(" 。") for p in re.split(r"[；;。\n]", f.recommendation or "") if p.strip(" 。")]
    steps = [{"text": p, "done": False} for p in parts[:6]] or [{"text": "依發現事項說明處理", "done": False}]
    if method == "rescan":
        steps.append({"text": "修正後，對同一資產重新掃描；未再偵測到時系統會自動標記為已驗證", "done": False})
    else:
        steps.append({"text": "處理完成後提交說明，由另一位管理者確認", "done": False})
    return steps


def on_rescan_absent(db: Session, f: Finding, analysis_id) -> None:
    """Called when a rescan no longer observes the finding (finding already marked remediated)."""
    t = db.query(RemediationTask).filter_by(finding_id=f.id).one_or_none()
    if t is None or t.status in ("risk_accepted", "false_positive", "verified"):
        return
    t.status, t.verified_at, t.verified_by = "verified", now(), None
    t.verification_analysis_id = analysis_id
    t.verification_note = "重新掃描同一資產未再偵測到，且相關工具本次正常執行。"


def on_rescan_present(db: Session, f: Finding, analysis_id) -> None:
    """Called when a rescan still observes the finding: a submitted fix did not work."""
    t = db.query(RemediationTask).filter_by(finding_id=f.id).one_or_none()
    if t is None or t.status != "fix_submitted":
        return
    t.status = "verification_failed"
    t.verification_analysis_id = analysis_id
    t.verification_note = "已提交修補，但重新掃描仍偵測到此問題。"


def attestation_evidence(f: Finding, t: RemediationTask, verifier_name: str) -> Evidence:
    return Evidence(
        tenant_id=f.tenant_id,
        observation="fact",  # the fact recorded is "a second person attested", not that the issue is gone
        source_type="manual",
        tool="cybershield-remediation",
        tool_version="0.1.0",
        rule_id=f.rule_id,
        location=f"task:{t.id}",
        content_sha256=sha256_hex(f"attest|{t.id}|{t.verified_at}"),
        redacted_excerpt=f"由 {verifier_name} 確認已處置（人工確認，未經重新掃描驗證）",
        detail=(t.verification_note or "")[:1000],
        data_origin=f.data_origin,
    )
