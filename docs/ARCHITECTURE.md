# 系統架構（ARCHITECTURE）

> 狀態：**已實作，Research Prototype v0.1.0-alpha**（與設計差異見 DECISIONS ADR-017～022；§3 為最初規劃的目錄，實際位置見其下註記）｜2026-11-28 建立、2026-11-29 依 v0.1.0-alpha 校正（§7、§9）｜依據 GOAL §3、§7 與 RF §5；決策細節見 `DECISIONS.md`。

## 1. 設計原則

1. **確定性優先**：規則引擎、靜態分析、威脅情資 adapter 產生 Finding；AI 只解釋與建議，不是判斷來源（RF §1 目標 3）。
2. **證據可追溯**：每個 Finding 至少連到一筆 Evidence；Evidence 記錄來源、工具與版本、時間、內容雜湊與遮蔽後摘錄、觀測類型（事實／推論／未知）。
3. **未知 ≠ 安全**：缺少證據或工具不可用時，狀態為 `unknown` / `needs_confirmation` / `unavailable`，不顯示「安全」。
4. **預設不外連、不執行**：不訪問可疑 URL、不執行受檢檔案、不自動連 MCP Server；外部服務必須由管理者明確配置。
5. **資料來源標示**：所有紀錄帶 `data_origin ∈ {authorized_real, synthetic, fixture, demo}`，UI 以徽章顯示（ADR-014）。
6. **低維運**：單一 PostgreSQL、DB 佇列、無 Redis/Neo4j/SIEM 依賴（ADR-002、006、007）。

## 2. 元件圖

```mermaid
flowchart LR
  subgraph Browser
    UI[React + Vite 前端<br/>繁中 UI]
  end
  subgraph App["應用信任域（單一企業部署或多租戶 SaaS）"]
    API[FastAPI API<br/>認證・租戶範圍・RBAC]
    W[Scan Worker<br/>獨立行程/容器<br/>逾時・大小限制・無網路]
    DB[(PostgreSQL)]
    AI[AI Adapter<br/>預設：確定性範本]
  end
  subgraph Fed["聯防研究原型（P2，模擬信任域）"]
    C[Federation Client<br/>每企業端]
    N1[Aggregator A]
    N2[Aggregator B]
    N3[Aggregator C]
    R[Reconstructor<br/>只收局部總和]
  end
  UI -- same-origin /api（Next rewrite） --> API
  API --> DB
  W -- 取 job / 寫結果 --> DB
  API --> AI
  DB --> C
  C -- share_j --> N1 & N2 & N3
  N1 & N2 & N3 -- a_j --> R
  R -- 聚合統計 --> API
```

## 3. 目錄規劃（monorepo）

```
backend/                 FastAPI（Python 3.12，uv 管理，lockfile 鎖版）
  app/
    core/                設定、安全（雜湊、CSRF、遮蔽）、租戶情境
    db/                  SQLAlchemy 2.x models、Alembic migrations
    api/                 routers（auth、tenants、assets、analyses、findings、decisions、audit、federation）
    analyzers/
      message_url/       訊息與 URL 靜態分析（純詞法，無網路）
      skill_audit/       SKILL.md 與附屬文字檔靜態稽核
      mcp_audit/         MCP 設定與工具描述靜態稽核
      code_scan/         Semgrep/Gitleaks/Trivy/OSV adapter + SARIF 匯入
    intel/               威脅情資 adapter（Fixture 實作；真實 feed 需授權）
    risk/                序位排序規則、事件關聯
    ai/                  Provider 介面：TemplateProvider（預設）、LLMProvider（選用）
    jobs/                DB 佇列、worker 進入點、子行程沙箱封裝
  tests/{unit,integration,security}
（實作上：routers 位於 backend/app/routers/；排序、關聯、AI、稽核、情資等為 backend/app/ 下的單一模組（risk.py、correlation.py、ai.py、audit.py、intel.py、intel_feeds.py、incidents.py、remediation.py）；migrations 為 backend/alembic/versions/ 0001–0012；聯防程式位於 backend/app/federation/，實驗位於 backend/experiments/）
frontend/                React 19＋Vite＋react-router（TypeScript），nginx 容器（ADR-046）
  e2e/                   Playwright
fixtures/                合成資料集（每個子目錄附 DATASET_CARD.md）
docs/                    本文件群
docker-compose.yml       db、migrate、api、worker、frontend、node-a/b/c（3 個聚合節點，常駐）
```

## 4. 資料模型（核心實體）

所有租戶資料表皆有 `tenant_id NOT NULL`、`created_at`、`data_origin`。

| 實體 | 重點欄位 | 備註 |
|---|---|---|
| Tenant | id, name, settings(jsonb), federation_opt_in | |
| User | id, email, password_hash(argon2id), is_active | 與 Tenant 透過 Membership(role) 關聯 |
| Membership | user_id, tenant_id, role ∈ {owner, admin, analyst, viewer} | RBAC 基礎 |
| Asset | id, tenant_id, type, name, criticality(1–4), exposure ∈ {internet, internal, unknown}, authorization(授權者、時間、範圍) | 程式碼掃描必須指向已授權資產 |
| ScanJob | id, tenant_id, asset_id?, kind, status, limits, tool_versions, started/finished, error | 狀態：queued/running/succeeded/failed/timeout/unavailable |
| Finding | id, tenant_id, asset_id?, category, title, severity, confidence, exposure, status, rank_key, source_module | status：open/needs_confirmation/accepted_risk/remediated/false_positive |
| Evidence | id, finding_id, tenant_id, observation ∈ {fact, inference, unknown}, source_type, tool, tool_version, rule_id, location, content_sha256, redacted_excerpt, collected_at | 原始內容不直接存入；只存雜湊與遮蔽摘錄 |
| Indicator | id, tenant_id, type(domain/url/hash/package…), value_normalized, first/last_seen | |
| Event | id, tenant_id, time_window, finding_ids, relation_basis, kind ∈ {observed, candidate} | P1 關聯 |
| GraphEdge | tenant_id, src(type,id), dst(type,id), relation, evidence_id?, observation | 關聯圖 |
| Decision | id, tenant_id, finding_id/event_id, recommendation, outcome ∈ {approved, rejected, pending}, decided_by, rationale | 人工決策 |
| AuditLog | id, tenant_id?, actor, action, target, ts, ip_hash, details(遮蔽) | append-only；不得含秘密 |
| AggregationRound | id, categories, window, participants, k_min, q, B, m, status, totals? | P2 |

## 5. 請求與處理流程

1. **同步分析**（訊息/URL、Skill、MCP）：輸入受大小限制 → 解析（純文字）→ 規則 → 產生 Finding+Evidence → 回傳結果頁。
2. **非同步掃描**（程式碼）：API 建立 ScanJob（驗證資產授權）→ worker 以 `SELECT … FOR UPDATE SKIP LOCKED` 取件 → 子行程執行掃描器（逾時、輸出大小上限、無網路）→ 正規化 → 遮蔽 → 寫入 Finding/Evidence。
3. **排序與解釋**：risk 模組計算 `rank_key`（序位詞典序）→ AI adapter 依結構化證據產生繁中說明（預設範本）→ 使用者核准/拒絕/待確認 → AuditLog。
4. **聯防（P2）**：企業端由本地 Finding 計數 → 驗證範圍 → 切份額 → 各節點局部加總 → 重建端輸出總計 → 達 k_min 才發布。協調者（`open_round`／`finalize_round`）與企業 client（`client_submit`）可作為獨立程序執行（ADR-021 修訂）；仍在同一主機，屬模擬信任域。

## 6. 信任邊界

| 邊界 | 說明 | 控制 |
|---|---|---|
| Browser ↔ API | 使用者輸入不可信 | Session cookie(HttpOnly, Secure, SameSite=Lax)、CSRF token、Pydantic 驗證、輸出編碼 |
| API ↔ Worker | Worker 處理不可信檔案 | 分離行程/容器、無網路、唯讀程式碼、逾時、檔案大小/數量限制、非 root |
| 系統 ↔ AI 供應商 | 資料外送 | 預設停用；租戶 opt-in；只送遮蔽後結構化欄位；回應 schema 驗證；不提供工具 |
| 企業端 ↔ 聚合節點 | 份額傳輸 | 每節點獨立憑證；原型同機容器僅「模擬」信任域 |
| 受檢內容 ↔ 系統邏輯 | 受檢文字可能含提示注入 | 視為資料；不得影響規則、權限或觸發工具 |

## 7. 部署

- 開發：`docker compose up`（PostgreSQL 容器 + 本機 uv/npm 熱重載皆可）。
- 容器：非 root、唯讀根目錄、`cap_drop: ALL`、`no-new-privileges`，不使用 `privileged`，不掛載宿主敏感路徑與 Docker socket；worker 只接 `internal` 網路（ADR-017）。
- 已知環境（2026-11-28 量測，2026-11-29 複核相同）：Python 3.12.10、Node 22.12.0、npm 10.9.0、uv 0.13.7、Docker 28.5.1（Linux engine 運作中）、git 2.54。Semgrep/Gitleaks/Trivy/OSV-Scanner **未安裝在作者主機上**，但已打包進 worker 容器映像（Gitleaks v8.30.1、Semgrep 1.187.0、OSV-Scanner 2.7.1、Trivy 0.76.2）；OSV-Scanner／Trivy 未提供離線漏洞庫時顯示 unavailable。

## 8. NIST CSF 2.0 對應（引自 RF §8，不宣稱符合認證）

Govern＝租戶/權限/稽核；Identify＝資產/依賴；Protect＝事前稽核與修補建議；Detect＝靜態分析與聯防統計；Respond＝人工審查與建議；Recover＝紀錄與復原建議（後續）。

## 9. 第二階段目標架構（2026-11-29，設計；尚未實作的部分已標示）

六個組成與現有程式的對應（不重構為新 monorepo，只新增 `extension/` 目錄與後端模組）：

| 組成 | 現有實作 | 第二階段新增 | 狀態 |
|---|---|---|---|
| Dashboard | `frontend/`（React＋Vite）＋ `backend/app/routers` | 裝置權杖與綁定碼、瀏覽器事件、知識庫查詢頁、改善任務、簡易模式 | ✅ |
| Browser | 無 | `extension/`：單一 MV3 擴充功能，模組可開關（ADR-024）；165 情資同步與需明確啟用的 DNR 封鎖（預設關閉，ADR-040） | ✅ |
| Security Scanner | `backend/app/analyzers`、worker | 供擴充功能共用的規則 JSON（`fixtures/rules`） | ✅ |
| Incident Intelligence | 無 | `backend/app/incidents.py`、`kb_refresh.py`：來源 adapter、案例模型、pg_trgm 檢索（ADR-026、027）；時間軸 1,550 起 | ✅ |
| Threat Intel（真實） | Fixture 情資 | `backend/app/intel_feeds.py`：165 涉詐網域（migration 0011，ADR-038）；`/api/browser/intel-bundle` 供擴充功能下載 | ✅ |
| Decision Engine | `findings_service`、`risk.py`、`correlation.py`、`ai.py` | 瀏覽器事件與知識庫引用進入同一套 Finding／Evidence；改善任務驗證（`remediation.py`，ADR-037、041） | ✅ |
| Collaborative Defense | `backend/app/federation/` | 補測與文件；不改協定 | ✅（單機模擬） |

```mermaid
flowchart LR
  subgraph Browser["瀏覽器（使用者裝置，本地分析）"]
    SL[ScamLens] --> EV[事件（只含類別、規則、遮蔽證據）]
    PS[AI Privacy Shield] --> EV
  end
  EV -- 裝置權杖 browser:report --> API[FastAPI]
  API -- 165 清單（sha256＋ETag，只下載不上傳網址） --> IB[本機情資副本]
  IB --> SL
  IB -. 使用者明確啟用後 .-> DNR[Chrome declarativeNetRequest 封鎖]
  API --> FE[Finding/Evidence（待確認）]
  FE --> RK[排序與關聯]
  RK --> KB[事件知識庫：引用式檢索]
  KB --> UI[Dashboard 建議（附來源）]
  FE --> AGG[經授權的安全聚合（計數份額）]
```

新增信任邊界：**瀏覽器 ↔ API**（裝置權杖、只寫、速率限制、事件一律待確認）；**外部資料來源 ↔ 知識庫**（人工審核、授權登錄、內容只當資料）。
