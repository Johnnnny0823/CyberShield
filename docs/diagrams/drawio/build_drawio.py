"""Generate the editable draw.io diagrams (07-13) from the facts below, then export SVG/PNG with draw.io.

Usage (repo root):  python docs/diagrams/drawio/build_drawio.py [path-to-draw.io.exe]
Every component carries a status: 已實作 / 實驗性 / 開發中（分支） / 規劃中. Planned items use dotted grey
borders and never solid lines. Code locations are in the tooltip of each shape (open in draw.io, hover).
"""

import html
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import quoteattr

HERE = Path(__file__).resolve().parent
FONT = "Microsoft JhengHei,Noto Sans TC,PingFang TC,sans-serif"
STATUS = {
    "done": ("已實作", "#E8F4F1", "#0F7B6C", ""),
    "exp": ("實驗性", "#FDF3E7", "#B5651D", "dashed=1;"),
    "dev": ("開發中（分支，未合併）", "#EEF0FB", "#4C5BD4", "dashed=1;dashPattern=8 4;"),
    "plan": ("規劃中", "#F5F6F7", "#8A939C", "dashed=1;dashPattern=1 4;"),
}


class D:
    def __init__(self, name, title, subtitle, w=1600, h=900):
        self.name, self.title, self.subtitle, self.w, self.h = name, title, subtitle, w, h
        self.cells, self.n = [], 2

    def _id(self):
        self.n += 1
        return f"c{self.n}"

    def _cell(self, value, style, x, y, w, h, tooltip=None, vertex=True):
        cid = self._id()
        attrs = f' tooltip={quoteattr(tooltip)}' if tooltip else ""
        geo = f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/>'
        if tooltip:
            self.cells.append(
                f'<UserObject id="{cid}" label={quoteattr(value)}{attrs}><mxCell style="{style}" vertex="1" parent="1">{geo}</mxCell></UserObject>'
            )
        else:
            self.cells.append(f'<mxCell id="{cid}" value={quoteattr(value)} style="{style}" vertex="1" parent="1">{geo}</mxCell>')
        return cid

    def zone(self, label, x, y, w, h, color="#B08D57", fill="none"):
        st = (f"rounded=1;arcSize=2;html=1;dashed=1;dashPattern=10 5;fillColor={fill};strokeColor={color};"
              f"verticalAlign=top;align=left;spacingLeft=10;spacingTop=4;fontStyle=1;fontSize=13;fontColor={color};fontFamily={FONT};")
        return self._cell(html.escape(label), st, x, y, w, h)

    def node(self, title, sub, status, x, y, w=220, h=86, code=None):
        tag, fill, stroke, dash = STATUS[status]
        v = (f"<b style='font-size:15px'>{html.escape(title)}</b>"
             + (f"<br><span style='font-size:11px;color:#4A5B6E'>{html.escape(sub)}</span>" if sub else "")
             + f"<br><span style='font-size:11px;font-weight:bold;color:{stroke}'>{tag}</span>")
        st = (f"rounded=1;arcSize=8;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};strokeWidth=2;{dash}"
              f"fontFamily={FONT};fontColor=#1B2B3A;")
        return self._cell(v, st, x, y, w, h, tooltip=("程式位置：" + code) if code else None)

    def note(self, text, x, y, w, h, size=12, color="#4A5B6E", bold=False, align="left"):
        st = (f"text;html=1;whiteSpace=wrap;align={align};verticalAlign=top;fontSize={size};fontColor={color};"
              f"fontFamily={FONT};{'fontStyle=1;' if bold else ''}")
        return self._cell(text, st, x, y, w, h)

    def edge(self, a, b, label="", kind="main", exit=None, entry=None):
        colors = {"main": ("#0F7B6C", ""), "call": ("#5B6B7C", ""), "ctrl": ("#C0392B", "dashed=1;"),
                  "plan": ("#8A939C", "dashed=1;dashPattern=1 4;"), "async": ("#6C4AB6", "dashed=1;")}
        c, dash = colors[kind]
        st = (f"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;endFill=1;strokeWidth=2;strokeColor={c};{dash}"
              f"fontFamily={FONT};fontSize=11;fontColor={c};labelBackgroundColor=#FFFFFF;")
        if exit:
            st += f"exitX={exit[0]};exitY={exit[1]};exitDx=0;exitDy=0;"
        if entry:
            st += f"entryX={entry[0]};entryY={entry[1]};entryDx=0;entryDy=0;"
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(html.escape(label))} style="{st}" edge="1" parent="1" source="{a}" target="{b}">'
            f'<mxGeometry relative="1" as="geometry"/></mxCell>'
        )

    def frame(self, sources):
        self.note(f"<b>{html.escape(self.title)}</b>", 30, 14, 1100, 36, size=24, color="#0B2545")
        self.note(html.escape(self.subtitle), 30, 50, 1250, 24, size=13)
        self.note("CyberShield AI｜2026-12-14｜分支 refactor/vite-frontend", self.w - 430, 18, 400, 20, size=11, align="right")
        y = self.h - 64
        x = 30
        self.note("<b>狀態</b>", x, y, 40, 20, size=12)
        x += 44
        for key in ("done", "exp", "dev", "plan"):
            tag, fill, stroke, dash = STATUS[key]
            self._cell("", f"rounded=1;html=1;fillColor={fill};strokeColor={stroke};strokeWidth=2;{dash}", x, y, 28, 16)
            self.note(tag, x + 34, y - 1, 170 if key == "dev" else 70, 20, size=11)
            x += 210 if key == "dev" else 110
        self.note("<b>線條</b>　綠＝主要流程　灰＝一般呼叫　紅虛線＝跨信任邊界或安全控制　紫虛線＝非同步／人工　灰點線＝規劃中",
                  x + 20, y - 1, self.w - x - 50, 20, size=11)
        self.note("依據：" + html.escape(sources), 30, self.h - 36, self.w - 60, 20, size=10, color="#6B7C8F")

    def xml(self):
        body = "".join(self.cells)
        return (f'<mxfile host="CyberShield build_drawio.py"><diagram id="{self.name}" name="{html.escape(self.title)}">'
                f'<mxGraphModel dx="{self.w}" dy="{self.h}" grid="1" gridSize="10" guides="1" page="1" pageWidth="{self.w}" '
                f'pageHeight="{self.h}" background="#FFFFFF" math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
                f"{body}</root></mxGraphModel></diagram></mxfile>\n")


def system():
    d = D("07-system-architecture", "07 系統架構 System Architecture",
          "使用者如何透過瀏覽器與 Chrome 擴充功能使用 CyberShield；各服務都在同一台主機的 Docker Compose 內（TLS 與正式部署見圖 09／10）")
    d.zone("使用者裝置", 30, 100, 270, 420)
    d.zone("Docker Compose（單一主機，連接埠只綁 127.0.0.1）", 330, 100, 900, 660)
    d.zone("外部網際網路", 1260, 100, 310, 420)
    admin = d.node("瀏覽器 Dashboard", "管理者／分析人員", "done", 55, 150, code="frontend/src")
    ext = d.node("Chrome 擴充功能", "員工端警示、裝置權杖", "done", 55, 250, code="extension/src")
    fe = d.node("前端 nginx＋React SPA", "靜態頁面、安全標頭、/api 同源代理", "done", 370, 150, 250, code="frontend/nginx.conf, frontend/src/main.tsx")
    api = d.node("API（FastAPI）", "登入、權限、發現事項、改善任務、知識庫", "done", 680, 150, 250, code="backend/app/main.py, backend/app/routers")
    wk = d.node("掃描 Worker", "程式碼掃描；internal 網路、無外網", "done", 370, 350, 250, code="backend/app/worker.py, backend/app/analyzers/code_scan")
    db = d.node("PostgreSQL", "多租戶資料（RLS）、稽核鏈", "done", 680, 350, 250, code="backend/app/db.py, backend/migrations")
    fed = d.node("聯防節點 A／B／C", "隱私保護彙總（同主機模擬）", "exp", 990, 580, 220, code="backend/app/federation")
    exp = d.node("弱點報告匯入（Exposure Advisor）", "nmap XML／弱點清單 CSV", "dev", 680, 580, 250, code="feat/exposure-advisor: backend/app/analyzers/exposure")
    cv = d.node("CyberVerity 新聞查核", "主張層級證據查核", "plan", 370, 580, 250, code="feat/cyberverity-prep: cyberverity/（只有資料格式）")
    llm = d.node("選用 LLM 供應商", "預設關閉；只產生說明文字", "exp", 1290, 150, 250, code="backend/app/ai.py, config llm_provider")
    intel = d.node("公開情資與事件來源", "管理者觸發匯入知識庫", "done", 1290, 350, 250, code="backend/app/intel_feeds.py, backend/app/kb_refresh.py")
    d.edge(admin, fe, "HTTP（本機）", "main")
    d.edge(fe, api, "同源 /api＋cookie＋CSRF", "main")
    d.edge(ext, api, "裝置權杖（只寫事件）", "ctrl", exit=(1, 0.5), entry=(0.15, 1))
    d.edge(api, db, "SET app.tenant_id（RLS）", "ctrl")
    d.edge(wk, db, "取工作、寫結果", "call")
    d.edge(api, llm, "已遮蔽的證據（選用）", "plan", exit=(1, 0.3), entry=(0, 0.3))
    d.edge(api, intel, "管理者手動匯入", "async", exit=(1, 0.6), entry=(0, 0.3))
    d.edge(api, fed, "份額（bearer）", "async", exit=(1, 0.9), entry=(0.25, 0))
    d.edge(exp, db, "合併後才併入發現事項", "plan", exit=(0.5, 0), entry=(0.5, 1))
    d.frame("docker-compose.yml、frontend/nginx.conf、backend/app/main.py、backend/app/ai.py、ADR-007／010／046、feat/exposure-advisor、feat/cyberverity-prep")
    return d


def dataflow():
    d = D("08-data-flow", "08 資料流程 Data Flow",
          "資料從輸入到改善驗證的路徑：每一步都留證據，AI 只產生說明，不做判定")
    ins = [("訊息／網址檢查", "使用者貼上文字", "done", "backend/app/analyzers/message_url.py"),
           ("Skill／MCP 稽核", "設定檔或程式壓縮檔", "done", "backend/app/analyzers/skill_audit.py, mcp_audit.py"),
           ("程式碼掃描", "上傳壓縮檔（10 MB 上限）", "done", "backend/app/analyzers/code_scan, archive.py"),
           ("瀏覽器事件", "擴充功能回報", "done", "backend/app/routers/browser.py"),
           ("弱點報告匯入", "nmap／弱點清單（分支）", "dev", "feat/exposure-advisor")]
    ids = [d.node(t, s, st, 30, 140 + i * 105, 220, 84, code=c) for i, (t, s, st, c) in enumerate(ins)]
    val = d.node("輸入驗證與遮蔽", "大小上限、格式、敏感值遮蔽", "done", 310, 330, 220, code="backend/app/security.py (redact), config max_*_bytes")
    ana = d.node("規則分析器", "確定性規則，不用 LLM 判定", "done", 580, 330, 220, code="backend/app/analyzers")
    fnd = d.node("發現事項＋證據", "事實／推論／未知 分開記錄", "done", 850, 330, 220, code="backend/app/findings_service.py, models.py")
    task = d.node("改善任務", "負責人、期限、做法", "done", 1120, 330, 200, code="backend/app/remediation.py")
    ver = d.node("改善驗證", "重新掃描，或第二位管理者確認", "done", 1370, 330, 210, code="backend/app/remediation.py (ADR-037)")
    aud = d.node("稽核紀錄", "雜湊鏈，可外部錨定", "done", 580, 580, 220, code="backend/app/audit.py")
    risk = d.node("風險排序與關聯", "嚴重度、資產重要性、事件關聯", "done", 850, 580, 220, code="backend/app/risk.py, correlation.py")
    ai = d.node("AI 說明（建議）", "只能引用既有證據 ID", "done", 1120, 580, 200, code="backend/app/ai.py")
    ui = d.node("Dashboard 與報告", "簡易／專業模式、PDF（分支）", "done", 1370, 580, 210, code="frontend/src/app")
    for i in ids:
        d.edge(i, val, "", "call")
    d.edge(val, ana, "已驗證", "main")
    d.edge(ana, fnd, "命中＋證據", "main")
    d.edge(fnd, task, "人工建立", "async")
    d.edge(task, ver, "", "main")
    d.edge(ver, fnd, "未再出現才結案", "ctrl", exit=(0.5, 0), entry=(0.5, 0))
    d.edge(fnd, risk, "", "main")
    d.edge(fnd, ai, "已遮蔽證據", "call", exit=(1, 0.8), entry=(0, 0.5))
    d.edge(ai, ui, "標示為建議", "call")
    d.edge(risk, ui, "排序結果", "call", exit=(0.5, 1), entry=(0.5, 1))
    d.edge(ana, aud, "每次寫入都記錄", "async")
    d.frame("backend/app/{analyzers,findings_service,risk,correlation,remediation,ai,audit}.py、ADR-010／037")
    return d


def security():
    d = D("09-security-trust-boundaries", "09 安全架構與信任邊界 Security Architecture & Trust Boundaries",
          "紅色虛線跨越信任邊界；每條線旁註明實際執行的控制。未列出的控制不代表存在")
    d.zone("邊界 1：使用者裝置（不可信輸入）", 30, 100, 300, 560, "#C0392B")
    d.zone("邊界 2：Docker 主機（應用信任域）", 360, 100, 860, 660, "#B08D57")
    d.zone("邊界 3：scan 網路（internal，無外網）", 380, 510, 300, 230, "#6C4AB6")
    d.zone("邊界 4：外部服務", 1250, 100, 320, 660, "#5B6B7C")
    br = d.node("瀏覽器", "外部文章、訊息視為不可信", "done", 60, 150, 240)
    ext = d.node("Chrome 擴充功能", "只存裝置權杖", "done", 60, 400, 240, code="extension/src")
    ng = d.node("nginx", "CSP script-src 'self'、frame-ancestors none、nosniff", "done", 400, 150, 260, 96, code="frontend/security-headers.mjs, nginx.conf")
    auth = d.node("登入與 Session", "argon2id、HttpOnly cookie、TOTP", "done", 720, 150, 230, code="backend/app/security.py, mfa.py")
    aud = d.node("稽核雜湊鏈", "外部錨定需人工", "done", 400, 320, 260, code="backend/app/audit.py")
    csrf = d.node("CSRF 與權限", "double-submit、RBAC 預設拒絕", "done", 720, 320, 230, code="backend/app/deps.py")
    db = d.node("PostgreSQL RLS", "每個請求設定租戶", "done", 990, 320, 210, code="backend/app/db.py")
    wk = d.node("掃描 Worker", "非 root、唯讀、cap_drop ALL", "done", 400, 570, 260, code="docker-compose.yml worker")
    sec = d.node("Secrets", ".env 環境變數（未接秘密管理服務）", "exp", 990, 570, 230)
    llm = d.node("LLM 供應商（選用）", "只收已遮蔽證據；無工具權限", "exp", 1280, 150, 260, code="backend/app/ai.py")
    tls = d.node("TLS 與正式部署", "尚未提供", "plan", 1280, 400, 260)
    d.edge(br, ng, "HTTP（本機）", "ctrl")
    d.edge(ng, auth, "同源 /api", "main")
    d.edge(auth, csrf, "已驗證 session", "main")
    d.edge(csrf, db, "tenant_id", "ctrl")
    d.edge(csrf, aud, "稽核事件", "async", exit=(0, 0.25), entry=(1, 0.25))
    d.edge(ext, csrf, "裝置權杖（只寫事件）", "ctrl", exit=(1, 0.5), entry=(0.1, 1))
    d.edge(wk, db, "DEFINER 函式取工作", "ctrl", exit=(0.8, 0), entry=(0.5, 1))
    d.edge(sec, csrf, "環境變數（API 程序）", "call", exit=(0, 0.5), entry=(0.75, 1))
    d.edge(auth, llm, "遮蔽後證據（選用）", "ctrl")
    d.frame("backend/app/{security,deps,db,audit,mfa,ai}.py、frontend/security-headers.mjs、docker-compose.yml、docs/SELF_SECURITY_AUDIT.md（K3／K4／K6 未修）")
    return d


def deployment():
    d = D("10-deployment", "10 部署架構 Deployment Architecture",
          "目前只支援單機 Docker Compose（研究原型），沒有公開部署；CI 只驗證，不部署")
    d.zone("開發者主機：docker compose（連接埠只綁 127.0.0.1）", 30, 100, 1080, 660)
    d.zone("network: backend", 60, 140, 700, 250, "#0F7B6C")
    d.zone("network: scan（internal）", 60, 420, 420, 200, "#6C4AB6")
    d.zone("network: federation", 790, 140, 300, 480, "#B5651D")
    d.zone("GitHub", 1140, 100, 430, 660, "#5B6B7C")
    fe = d.node("frontend", "nginx-unprivileged、uid 101、:3000", "done", 90, 190, 210, code="frontend/Dockerfile")
    api = d.node("api", "uvicorn :8000、非 root", "done", 330, 190, 190, code="backend/Dockerfile")
    mig = d.node("migrate", "alembic＋知識庫匯入（一次性）", "done", 540, 190, 200, code="docker-compose.yml migrate")
    db = d.node("db", "postgres:17-alpine、:5433、volume dbdata", "done", 330, 470, 200, code="docker-compose.yml db")
    wk = d.node("worker", "mem 2g、cpus 2、pids 256", "done", 90, 470, 200, code="docker-compose.yml worker")
    nodes = d.node("node-a／b／c", "聯防節點（同主機模擬）", "exp", 820, 190, 240, code="backend/app/federation/node.py")
    hard = d.note("<b>每個應用容器</b>：唯讀根檔案系統、tmpfs /tmp、cap_drop ALL、no-new-privileges、無 Docker socket、無主機掛載", 90, 650, 650, 50, size=12)
    ci = d.node("GitHub Actions CI", "後端、前端（含 nginx 映像檢查）、擴充功能、秘密掃描", "done", 1170, 150, 370, 96, code=".github/workflows/ci.yml")
    rel = d.node("Release／tag", "人工確認後才發布", "done", 1170, 330, 370, code="RELEASE_CHECKLIST.md")
    pub = d.node("公開部署／SaaS", "不提供（無公開主動偵測服務）", "plan", 1170, 510, 370)
    d.edge(fe, api, "/api 代理", "main")
    d.edge(api, db, "", "ctrl")
    d.edge(mig, db, "schema、KB", "async", exit=(0.5, 1), entry=(1, 0.25))
    d.edge(wk, db, "", "call")
    d.edge(api, nodes, "份額", "async", exit=(0.5, 0), entry=(0.5, 0))
    d.edge(ci, rel, "PR 通過＋人工核准", "async")
    d.frame("docker-compose.yml、frontend/Dockerfile、backend/Dockerfile、.github/workflows/ci.yml、RELEASE_CHECKLIST.md、ADR-007／042／044／046")
    return d


def ai_pipeline():
    d = D("11-ai-evidence-pipeline", "11 AI 與證據管線 AI & Evidence Pipeline",
          "上半部為已實作的說明層；下半部為規劃中的 CyberVerity 新聞查核。規則與人負責判定，AI 只解釋")
    d.zone("已實作：發現事項的 AI 說明（ADR-010）", 30, 100, 1540, 300, "#0F7B6C")
    d.zone("規劃中：CyberVerity（只有資料格式與 27 則樣本登錄，沒有查核結果）", 30, 430, 1540, 330, "#8A939C")
    ev = d.node("證據（已遮蔽）", "事實／推論／未知、規則 ID、位置", "done", 60, 180, 250, code="backend/app/ai.py EvidenceView")
    prov = d.node("說明產生器", "預設：繁中範本（無外部呼叫）；選用 LLM", "done", 370, 180, 270, code="backend/app/ai.py")
    chk = d.node("輸出驗證", "只能引用既有證據 ID、禁止宣稱已執行動作、欄位長度", "done", 700, 170, 290, 104, code="backend/app/ai.py ExplanationModel")
    show = d.node("顯示為「建議」", "不能觸發任何動作", "done", 1050, 180, 220, code="frontend/src/components/findings.tsx")
    hum = d.node("人工決定", "建立任務、標示誤判或接受風險", "done", 1320, 180, 220)
    d.edge(ev, prov, "", "main")
    d.edge(prov, chk, "草稿", "main")
    d.edge(chk, show, "通過才顯示", "ctrl")
    d.edge(show, hum, "", "async")
    a = d.node("文章登錄", "只存書目資料（27 則）", "dev", 60, 520, 220, code="feat/cyberverity-prep: samples/news-27.registry.json")
    c = d.node("主張擷取", "先人工標註", "plan", 320, 520, 200)
    r = d.node("證據檢索", "官方公告、原始研究優先（Hybrid RAG 規劃）", "plan", 560, 510, 260, 104)
    v = d.node("規則判定＋模型草稿", "五級：支持…無法查證", "plan", 860, 520, 240, code="feat/cyberverity-prep: cyberverity/models.py")
    rv = d.node("人工覆核", "最終判定", "plan", 1140, 520, 180)
    rep = d.node("查核報告", "不使用「假新聞」字眼", "plan", 1360, 520, 190)
    for x, y in ((a, c), (c, r), (r, v), (v, rv), (rv, rep)):
        d.edge(x, y, "", "plan")
    d.note("文章內容一律視為不可信資料：不得改變工具權限或系統指令（SPEC §2）。", 60, 650, 900, 24, size=12, color="#C0392B")
    d.frame("backend/app/ai.py、ADR-010、feat/cyberverity-prep: cyberverity/SPEC.md、models.py")
    return d


def dataset():
    d = D("12-dataset-evaluation", "12 資料集與評估管線 Dataset & Evaluation Pipeline",
          "保留集只能在資料公布後用一次、只看彙總；新資料集另行登錄，不得混入已凍結的資料")
    d.zone("已實作（研究凍結 v0.1.0-alpha）", 30, 100, 1100, 420, "#0F7B6C")
    d.zone("候選（未下載）", 1160, 100, 410, 420, "#8A939C")
    src = d.node("資料來源", "165 涉詐網域、Tranco、政府網址、AgentDojo", "done", 60, 160, 260, code="fixtures/, docs/DATASET_SOURCES.md")
    reg = d.node("資料登錄", "來源、授權、SHA-256", "done", 380, 160, 220, code="external_registry.json")
    split = d.node("時間切分", "開發集 ≤ 115/10；保留集 ≥ 115/11", "done", 660, 160, 230, code="docs/EVALUATION_PROTOCOL.md §2")
    frz = d.node("凍結", "rules_version 70b2c99eeeb931ef、tag v0.1.0-alpha", "done", 660, 340, 260, code="docs/HOLDOUT_FREEZE.md")
    ci = d.node("CI 凍結檢查", "規則或資料被改動即失敗", "done", 380, 340, 220, code="backend/scripts/check_research_freeze.py")
    ev = d.node("保留集評估", "窗口只用一次、只輸出彙總", "done", 940, 160, 170, 104, code="backend/experiments/holdout.py")
    res = d.node("結果檔", "含 commit 與工作區狀態", "done", 940, 360, 170, code="docs/results/external/")
    kag = d.node("Kaggle／UCI 等候選", "PhiUSIIL、Phishing URL／Email 等 17 筆", "plan", 1190, 160, 350, code="docs/DATASET_CANDIDATES.md")
    newreg = d.node("新資料另行登錄與切分", "與既有保留集分開", "plan", 1190, 360, 350)
    d.edge(src, reg, "", "main")
    d.edge(reg, split, "", "main")
    d.edge(split, ev, "保留集", "ctrl")
    d.edge(split, frz, "", "main")
    d.edge(frz, ci, "", "ctrl")
    d.edge(ev, res, "", "main")
    d.edge(kag, newreg, "授權確認後", "plan")
    d.note("<b>只代表 T1（網域辨識）</b>：T2 完整網址、T3 網頁內容、T4 訊息辨識沒有合法的臺灣評估資料，不能用 T1 結果推論。", 60, 560, 1060, 40, size=12)
    d.frame("docs/EVALUATION_PROTOCOL.md、docs/HOLDOUT_FREEZE.md、backend/experiments/holdout.py、backend/scripts/check_research_freeze.py、ADR-043")
    return d


def roadmap():
    d = D("13-product-roadmap", "13 產品路線圖 Product Roadmap（GOAL V2.1）",
          "每個階段都需要獨立 commit、測試、驗收與回滾；未完成階段不代表已有的能力")
    phases = [
        ("Phase 0", "現況盤點與 Baseline", "done", "完成（GO）"),
        ("Phase 1", "Vite、Oxc、CI、架構圖、README", "dev", "分支 refactor/vite-frontend"),
        ("Phase 2", "Exposure Advisor 相容與真實驗證", "dev", "F1–F4 在分支；正式發布 HOLD"),
        ("Phase 3", "CyberVerity MVP", "plan", "只有規格與 27 則樣本登錄"),
        ("Phase 4", "公開資料與在地反詐騙驗證", "plan", "候選清單；未下載"),
        ("Phase 5", "整合、UI/UX、完整 E2E", "plan", ""),
        ("Phase 6", "AI Agent 安全與事件調查", "plan", "依實際需求再評估"),
    ]
    prev = None
    for i, (p, t, st, note) in enumerate(phases):
        x = 40 + i * 220
        n = d.node(p, t, st, x, 220, 200, 110)
        if note:
            d.note(html.escape(note), x, 345, 200, 60, size=11)
        if prev:
            d.edge(prev, n, "", "plan" if st == "plan" else "main")
        prev = n
    d.note("<b>阻礙（需專案負責人）</b><br>・合法取得並去識別化的真實弱點報告<br>・真人操作測試對象<br>・Kaggle 帳號下載與逐一授權確認<br>・合併、推送、發布與解除功能凍結的授權",
           40, 460, 700, 130, size=13)
    d.note("<b>不做</b><br>・未授權外部掃描、自主攻擊、公開主動偵測服務<br>・以 LLM 作為唯一安全控制<br>・為了使用 AI 而使用 AI",
           800, 460, 700, 130, size=13)
    d.frame("GOAL V2.0／V2.1、docs/ROADMAP.md、Phase 1 結案報告（未納入 repo）")
    return d


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else None
    for f in (system, dataflow, security, deployment, ai_pipeline, dataset, roadmap):
        d = f()
        src = HERE / f"{d.name}.drawio"
        src.write_text(d.xml(), encoding="utf-8", newline="\n")
        if exe:
            for fmt, extra in (("svg", []), ("png", ["--scale", "2"])):
                out = HERE.parent / fmt / f"{d.name}.{fmt}"
                subprocess.run([exe, "--export", "--format", fmt, *extra, "--border", "0", "--output", str(out), str(src)], check=True)
        print("ok", d.name)


if __name__ == "__main__":
    main()
