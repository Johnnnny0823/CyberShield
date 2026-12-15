"""Plain-language risk groups for the Dashboard's simple mode (PRODUCT_USABILITY_REVIEW §2).

Groups findings by rule family and answers four questions in everyday Traditional Chinese:
what is the risk, why it matters, what to do, how to confirm it is fixed. Texts are fixed templates written for
this project (not generated); the expert view keeps the full technical evidence.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, RemediationTask
from app.remediation import RESCANNABLE, verification_basis

ACTIVE = ("open", "needs_confirmation")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Group:
    key: str
    prefixes: tuple[str, ...]
    title: str
    why: str
    actions: tuple[str, ...]


GROUPS = (
    Group(
        "phishing",
        ("MSG-", "URL-", "INTEL-DOMAIN", "PAGE-"),
        "員工收到疑似詐騙或釣魚的訊息、網址或網頁",
        "這類訊息會騙人輸入帳號密碼、信用卡或匯款。只要一位同仁上當，公司信箱或金錢就可能被盜用。",
        (
            "提醒收到訊息的同仁不要點連結、不要回覆、不要依指示付款",
            "刪除或檢舉這些訊息",
            "若有人已輸入資料：立刻改密碼並通知負責 IT 的人",
        ),
    ),
    Group(
        "secrets",
        ("CS-SECRET", "GITLEAKS-", "SKILL-SECRET", "MCP-PLAINTEXT-SECRET"),
        "程式或設定檔裡直接寫了密碼或金鑰",
        "拿到程式碼的人（包含外包廠商或外洩時的攻擊者）就能直接用這些密碼登入你的系統或雲端服務。",
        (
            "把密碼或金鑰從檔案中移除，改放在安全的設定位置",
            "到對應的服務把舊的密碼或金鑰作廢並換新",
            "請工程人員確認版本紀錄裡也沒有舊密碼",
        ),
    ),
    Group(
        "dependencies",
        ("CS-DEP", "INTEL-PACKAGE", "OSV-", "TRIVY-", "MCP-INTEL", "MCP-UNPINNED", "SKILL-UNPINNED"),
        "使用了有已知問題、或沒有固定版本的外部套件",
        "外部套件出問題時，你的系統會跟著出問題；沒有固定版本時，套件被換成惡意版本也不會察覺。",
        ("請工程人員依建議升級或替換套件", "把套件版本固定下來（鎖定版本）", "定期重新掃描"),
    ),
    Group(
        "ai_tools",
        ("SKILL-", "MCP-"),
        "公司使用的 AI 工具（Skill、MCP）有危險的設定或指令",
        "AI 工具常被授予讀寫檔案或執行指令的權限；設定不當時，可能被網頁或文件中的惡意文字操縱，刪除或外傳資料。",
        ("移除不需要的權限與危險指令", "只使用來源可信、版本固定的工具", "修改後重新上傳稽核"),
    ),
    Group(
        "privacy",
        ("PRIV-",),
        "有人把個資或公司機密貼進 AI 網站",
        "貼進外部 AI 服務的內容可能被保存或用於其他用途，客戶個資外流也可能違反個資法。",
        (
            "提醒同仁不要把客戶資料、密碼、金鑰貼進 AI 工具",
            "必要時改用公司核准、簽有資料處理約定的 AI 服務",
            "若貼的是密碼或金鑰：立刻作廢並換新",
        ),
    ),
    Group(
        "agent",
        ("AGENT-",),
        "網頁裡藏有想操控 AI 助理的文字",
        "使用 AI 助理瀏覽或摘要這類網頁時，AI 可能被藏起來的指令誘導去做你沒要求的事。",
        ("不要讓 AI 助理在這類網頁上自動執行動作", "回報給負責 IT 的人"),
    ),
    Group(
        "code",
        ("SEMGREP-", "CS-", "SARIF-"),
        "自家程式碼有安全弱點",
        "攻擊者可能利用這些弱點讀取資料或控制系統。",
        ("請工程人員依證據中的位置修正", "修正後重新掃描"),
    ),
)
OTHER = Group(
    "other", (), "其他需要檢查的項目", "系統偵測到可能的風險，需要人員判斷。", ("打開明細了解內容，必要時諮詢資安人員",)
)


def group_for(rule_id: str) -> Group:
    for g in GROUPS:
        if any(rule_id.startswith(p) for p in g.prefixes):
            return g
    return OTHER


def confirm_text(rescannable: bool, mixed: bool) -> str:
    if mixed:
        return "程式、Skill、MCP 類：修正後重新掃描同一資產，系統沒有再偵測到才算改善成功；其餘項目由另一位管理者確認處置。"
    if rescannable:
        return "修正後對同一資產重新掃描，系統沒有再偵測到，才算改善成功（勾選完成不算）。"
    return "這類問題無法重新掃描；處理後提交說明，由另一位管理者確認（公司只有一位管理者時，提交 3 天後可自我確認，會標示「未經獨立驗證」）。"


def simple_summary(db: Session, tenant_id) -> dict:
    from app.remediation import expire_risk_acceptances

    if expire_risk_acceptances(db, tenant_id):
        db.commit()
    rows = db.scalars(select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(ACTIVE))).all()
    tasks = {t.finding_id: t for t in db.scalars(select(RemediationTask).where(RemediationTask.tenant_id == tenant_id))}
    buckets: dict[str, list[Finding]] = {}
    for f in rows:
        buckets.setdefault(group_for(f.rule_id).key, []).append(f)
    by_key = {g.key: g for g in (*GROUPS, OTHER)}
    out = []
    for key, fs in buckets.items():
        g = by_key[key]
        fs.sort(key=lambda f: (SEV_ORDER.get(f.severity, 9), f.rank_key), reverse=False)
        worst = min(fs, key=lambda f: SEV_ORDER.get(f.severity, 9)).severity
        resc = {f.source_module in RESCANNABLE and f.asset_id is not None for f in fs}
        task_states = [tasks[f.id].status for f in fs if f.id in tasks]
        origins = {f.data_origin for f in fs}
        out.append(
            {
                "key": key,
                "title": g.title,
                "why": g.why,
                "actions": list(g.actions),
                "confirm": confirm_text(True in resc, len(resc) > 1),
                "count": len(fs),
                "high_count": sum(f.severity in ("critical", "high") for f in fs),
                "worst_severity": worst,
                "tasks": {
                    "none": len(fs) - len(task_states),
                    "in_progress": sum(s in ("todo", "in_progress", "verification_failed") for s in task_states),
                    "waiting_verification": sum(s == "fix_submitted" for s in task_states),
                },
                "examples": [{"id": str(f.id), "title": f.title, "severity": f.severity} for f in fs[:3]],
                "simulated": origins <= {"synthetic", "demo", "fixture"},
            }
        )
    out.sort(key=lambda g: (SEV_ORDER.get(g["worst_severity"], 9), -g["high_count"], -g["count"]))
    tasks = db.scalars(select(RemediationTask).where(RemediationTask.tenant_id == tenant_id)).all()
    closed = [t.status for t in tasks]
    basis = [verification_basis(t) for t in tasks]
    return {
        "active_total": len(rows),
        "high_total": sum(f.severity in ("critical", "high") for f in rows),
        "groups": out,
        "tasks": {
            "verified": sum(s == "verified" for s in closed),
            # V3.1 IR-02: a person's confirmation is not a scan observation; shown apart.
            "verified_by_scan": basis.count("scan_observation"),
            "confirmed_by_person": basis.count("second_person") + basis.count("self_attested"),
            "waiting_verification": sum(s == "fix_submitted" for s in closed),
            "in_progress": sum(s in ("todo", "in_progress", "verification_failed") for s in closed),
        },
    }
