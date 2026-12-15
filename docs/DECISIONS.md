# 技術決策紀錄（DECISIONS / ADR）

> 格式：狀態｜背景｜決策｜後果。狀態：Accepted / Proposed / Superseded。日期皆為 2026-11-28，除非另註。
> 問題來源編號（C*、F*）見 `SPEC_REVIEW.md`。

---

### ADR-001 技術棧與 monorepo — Accepted
- **背景**：GOAL §3 建議 Next.js/TS + FastAPI + PostgreSQL + Docker Compose + Pytest/Playwright；工作區為空專案。
- **決策**：採用該技術棧，單一 repo（`backend/`、`frontend/`、`federation/`、`fixtures/`、`docs/`）。Python 以 uv 管理、npm 管理前端（本機無 pnpm）。所有依賴鎖版於 lockfile，首次加入時記錄版本與授權於 `docs/DEPENDENCIES.md`。
- **後果**：雙語言維護成本；換來 GOAL 一致性與成熟生態。

### ADR-002 PostgreSQL 為主要資料庫 — Accepted
- **背景**：GOAL 允許 SQLite 作「明確標示的單機替代」。本機 Docker 可用。
- **決策**：開發、整合測試、E2E 一律 PostgreSQL（compose）。SQLite 僅允許用於不碰 DB 特性的純單元測試；租戶隔離與 RLS 測試必須跑 PostgreSQL。
- **後果**：避免「SQLite 測過、PostgreSQL 出錯」的偏差；需要 Docker 才能跑整合測試。

### ADR-003 租戶隔離策略 — Accepted
- **決策**：
  1. 所有租戶資料表 `tenant_id NOT NULL` 並建索引。
  2. 每個請求由 session 解析出 `TenantContext`，repository 函式強制要求此參數（型別層面無法省略）。
  3. SQLAlchemy `do_orm_execute` + `with_loader_criteria` 全域加入 tenant 條件作第二道防線。
  4. 跨租戶存取回 **404**（避免資源列舉）。
  5. P1 加入 PostgreSQL Row-Level Security 作第三道防線（以 `SET LOCAL app.tenant_id`）。
- **後果**：每個新端點都需有跨租戶拒絕的整合測試（驗收標準 AC-G4）。

### ADR-004 認證與授權 — Accepted
- **決策**：本地帳號 + argon2id 雜湊（`argon2-cffi`）；伺服器端 session（DB 儲存、隨機 256-bit token、只存雜湊）；cookie HttpOnly/Secure/SameSite=Lax；CSRF 雙重提交 token；登入速率限制。角色：owner/admin/analyst/viewer，端點以宣告式權限、預設拒絕。前端經 Next.js rewrite 同源呼叫 API。
- **Demo**：提供 `seed --demo` 建立明確標示 `data_origin=demo` 的示範租戶；示範帳密只寫在 `fixtures/demo/README.md`，不寫進程式碼常數。
- **後果**：暫不做 SSO/OAuth；未來企業整合時另立 ADR。

### ADR-005 統一 Finding/Evidence schema 提前於 S2 — Accepted
- **背景**：C7。
- **決策**：所有分析模組自第一個切片起輸出同一 schema（見 ARCHITECTURE §4）；Evidence 必填 `observation ∈ {fact, inference, unknown}`、工具與版本、內容雜湊。
- **後果**：P1 排序與關聯不需資料遷移重寫。

### ADR-006 關聯圖以關聯式資料表實作 — Accepted
- **背景**：C6、GOAL §3。
- **決策**：`graph_edges` 表；查詢以遞迴 CTE。每條邊須引用 Evidence 或標示 `inference`。不引入 Neo4j。
- **後果**：大規模圖演算法效能有限；待資料量證實需求後再評估。

### ADR-007 工作佇列與掃描隔離 — Accepted
- **背景**：GOAL §7 要求掃描與 Web API 隔離；C8。
- **決策**：DB 佇列（`scan_jobs` + `FOR UPDATE SKIP LOCKED`），獨立 worker 行程/容器；掃描器以 `subprocess` 參數陣列執行（`shell=False`）、逾時、輸出上限、暫存目錄隔離；容器 `network_mode: none`、非 root、唯讀根檔案系統、不掛 Docker socket。不使用 Redis/Celery。
- **後果**：Windows 主機直接執行時無法套用 cgroup 限制，只有逾時與大小限制；完整資源限制以容器執行為準（記錄於 PROGRESS 的已知限制）。

### ADR-008 程式碼掃描 adapter — Accepted
- **決策**：
  - 介面 `ScannerAdapter.detect() -> available|unavailable(reason)`、`run(workspace) -> RawResult`、`normalize() -> [Finding]`。
  - 實作順序：SARIF 2.1.0 / 工具原生 JSON 匯入 → Gitleaks（秘密，輸出一律遮蔽）→ Semgrep CE（使用自有或授權相容規則）→ OSV-Scanner（需離線 DB）→ Trivy（需離線 DB）。
  - worker 映像內以固定版本＋SHA256 校驗安裝工具。
  - 授權（加入前再以官方來源確認）：Gitleaks MIT、Trivy Apache-2.0、OSV-Scanner Apache-2.0、Semgrep CE 引擎 LGPL-2.1；**Semgrep Registry 規則另有授權條款，使用前需確認**。
  - 程式碼品質與安全 Finding 以 `category` 分開呈現。
- **後果**：目前本機四套工具皆未安裝，P0 初期以 SARIF 匯入＋合成 fixture 驗證正規化；工具實跑在 worker 容器內驗證。

### ADR-009 預設零外連 — Accepted
- **決策**：分析器不發任何網路請求；URL 分析為純詞法與結構特徵（`urllib.parse`、`idna`、`tldextract(suffix_list_urls=())`）。信譽查詢只透過 `IntelAdapter`，預設 `FixtureIntelAdapter`（結果標示 fixture）。任何真實情資 feed（如社群黑名單）需確認使用條款、由管理者啟用，並以離線匯入優先。
- **後果**：無法偵測僅靠即時信譽才能判斷的網址；在結果的「限制」欄揭露。

### ADR-010 AI Provider 抽象 — Accepted
- **決策**：介面 `explain(structured_evidence) -> Explanation(schema)`。預設 `TemplateProvider`（確定性繁中範本，無外部呼叫）。選用 `LLMProvider`：租戶 opt-in、只送遮蔽後結構化欄位、不提供工具、回應 JSON schema 驗證、只能引用既有 Evidence ID、記錄模型版本與送出內容雜湊。模型與 SDK 版本在實作時查官方文件決定，不寫死於規格。
- **後果**：無金鑰時系統完整可用；AI 品質研究（H1）需在 opt-in 環境另行執行。

### ADR-011 序位風險排序 — Accepted
- **決策**：`rank_key` 為詞典序元組：(證據狀態：已確認>可能>待確認) → 嚴重度 → 暴露程度(internet>internal>unknown) → 資產重要性 → 是否有已知利用證據(KEV 類，fixture) → 時間新近。不輸出攻擊機率或「分數百分比」。每個 Finding 的排序理由可展開顯示。P0 僅用（嚴重度, 信心）。
- **後果**：可解釋、可測試；H3 研究再與 CVSS-only、EPSS-only 比較。注意：`unknown` 暴露不得被排在最低（它不是「安全」），以「待確認」旗標提示。

### ADR-012 聯防秘密分享協定（研究原型）— Accepted
- **決策**：
  - 符號：N 企業、m=3 聚合節點、B 每方每維度上界、q 模數；要求 `N·B < q`。
  - q = 2^61 − 1（質數，便於日後擴充 Shamir）；啟動時斷言 `N·B < q`。
  - 份額：`secrets.randbelow(q)` 產生 m−1 份，末份 `(x − Σ) mod q`。
  - 每輪定義：round_id、威脅類別字典版本、固定時間窗、參與名單、k_min、截止時間。
  - 額外維度「該類別本地計數 > 0 的指示位元」，使總和可得「受影響企業數」而不揭露是哪幾家。
  - 失敗處理：任一參與者的任一份額缺失、逾時或重複 → 整輪中止，不發布部分結果。
  - 不實作 Paillier（C5）；**不宣稱差分隱私**；不等同 R9 方法。
- **後果**：限制見 THREAT_MODEL T17–T20、SPEC_REVIEW C2–C3。

### ADR-013 聯防訊號在排序中的權重上限 — Accepted
- **背景**：C4。
- **決策**：聯防預警只能把相關 Finding 標為「聯防關注」並提升至待確認佇列前段；不得改變 `confidence` 為 confirmed，不得自動建立高嚴重度 Finding。
- **後果**：降低投毒影響；H6 實驗另測「不回饋排序」與「回饋排序」兩條件。

### ADR-014 資料來源標示 — Accepted
- **決策**：所有紀錄 `data_origin ∈ {authorized_real, synthetic, fixture, demo}`；fixture adapter 產生的 Evidence 標示 `fixture`；UI 每頁顯示資料來源徽章；報表匯出保留標記。
- **後果**：防止以模擬資料冒充實測（使命 §四）。

### ADR-015 不可信上傳處理 — Accepted
- **決策**（預設值，可由設定調低不可調高超過硬上限）：單檔 1 MB（文字）、壓縮檔 10 MB、解壓後總量 50 MB、成員數 500、壓縮比 > 100 拒絕；拒絕絕對路徑、`..`、symlink、裝置檔；只接受 UTF-8 文字副檔名白名單（Skill/MCP 稽核）；原始內容處理後不落地保存（只存雜湊與遮蔽摘錄），除非租戶啟用保留並受保留政策約束。
- **後果**：大型 repo 需以「已授權工作區路徑」方式掃描（S5 另定）。

### ADR-017 Worker 網路隔離改為 internal 網路（修訂 ADR-007）— Accepted
- **背景**：`network_mode: none` 會讓 worker 連不到 PostgreSQL。
- **決策**：worker 只連接 `internal: true` 的 `scan` 網路（僅含 db），沒有對外路由；已實測容器內對外連線失敗（PROGRESS 2026-11-28）。另以 `mem_limit`、`cpus`、`pids_limit`、唯讀根目錄、`cap_drop: ALL` 限制資源。
- **後果**：worker 仍可存取資料庫（以最小權限角色 cs_app＋RLS）。

### ADR-018 序位排序採可解釋的「序位點數」（修訂 ADR-011）— Accepted
- **背景**：純詞典序會讓「已確認的低風險」排在「很可能的嚴重風險」之前，不合實務。
- **決策**：點數＝嚴重度(0–4) + 對外暴露(+1) + 關鍵資產(+1) + 已知遭利用證據(+1) − 信心不足(−1)，映射為 P1–P5；同分再依嚴重度、信心、利用證據、暴露、重要性、聯防旗標詞典序。每項加減都寫入 `rank_reasons` 顯示給使用者。仍是序位規則，不宣稱機率。
- **後果**：權重為設計假設，需 H3 的獨立標註資料驗證或調整。

### ADR-019 Worker 取件使用 SECURITY DEFINER 函式 — Accepted
- **決策**：`claim_scan_job()` 以 `FOR UPDATE SKIP LOCKED` 跨租戶取件並只回傳 (job_id, tenant_id)；worker 之後綁定該租戶，所有讀寫受 RLS 限制。app 角色不需 BYPASSRLS。

### ADR-020 外部 LLM 本版不整合 — Accepted
- **背景**：無授權金鑰；未完成資料外送評估。
- **決策**：只實作 provider 介面、遮蔽後輸入組裝與**輸出驗證層**（schema、只能引用既有 Evidence、禁止聲稱已執行動作），以測試替身驗證；`llm_provider()` 一律回傳 None，UI 與設定頁明示「未整合」。
- **後果**：P0 的 AI 說明由確定性範本提供；不冒充已整合 LLM。

### ADR-021 聯防協調者與 client 同程式（模擬）— Accepted
- **決策**：原型中 `run_round` 依序執行各企業的 `client_submit`，因此該程式能看到所有參與者的本地計數；節點可為行程內物件或 HTTP 容器。只能用來驗證協定正確性與成本，文件與 UI 均標示「模擬」。正式部署須讓每家企業在自己的環境執行 client。
- **修訂（2026-11-28）**：回合拆為四個獨立步驟，可分別以不同程序／容器執行：`open_round`（協調者，只讀參與名單）→ `client_submit`（每家企業一次，只綁定自己的租戶）→ `finalize_round`（協調者，只收各節點局部總和）→ `client_apply_feedback`（每家企業）。CLI：`federation-open`／`federation-submit`／`federation-finalize`／`federation-feedback`，需 HTTP 節點。測試以替換 `local_vector` 的方式證明協調者步驟不讀企業資料。**仍屬模擬**：所有程序在同一主機、共用同一個資料庫（多租戶 SaaS 情境下資料本就同庫，隔離靠 RLS），共用 bearer token。UI 的「開始一輪」按鈕仍使用單程式 `run_round`。

### ADR-022 評估資料看過結果後不調規則 — Accepted
- **決策**：H2/H4 的合成資料集在看過錯誤分析後，**不**針對其中樣本調整規則；任何規則修改都必須在新的、獨立的保留資料集上重新評估，並在 RESULTS 記錄版本。
- **後果**：避免結果因過擬合而虛增（H2 錯誤分析保留為已知弱點）。

### ADR-016 語言 — Accepted
- **決策**：UI 與使用者文件繁體中文；程式碼、識別字、commit message 英文；規則 ID 英文（如 `MSG-URGENCY-001`），顯示名稱繁中。

---

## 第二階段（2026-11-29，依 `CyberShield_AI_Phase2.md` 與 `docs/PHASE2_REVIEW.md`）

### ADR-023 第二階段範圍縮減 — Accepted
- **背景**：第二階段規格約為現有程式量的 3–4 倍，個人專案無法全部做到可測試、可解釋。
- **決策**：依 Milestone 順序推進，每個 Milestone 通過驗收才擴充。瀏覽器模組 M2 只做 ScamLens 與 AI Privacy Shield；其餘三個模組縮小為「偵測／捷徑／唯讀」版本（見 ADR-028、029 與 PHASE2_REVIEW §3）。新增文件合併（PHASE2_REVIEW X10）。
- **後果**：部分原規格功能延後，列入 ROADMAP 與 FUTURE_RESEARCH。

### ADR-024 瀏覽器擴充功能：最小權限與本地分析 — Accepted
- **決策**：單一 MV3 擴充功能、模組可個別開關。預設權限只用 `activeTab`、`storage`；自動保護所需的網站權限一律放 `optional_host_permissions`，由使用者同意後才申請。URL／文字分析**在本地執行**，不把瀏覽網址或 prompt 送到後端。規則資料以共用 JSON 提供，Python 與 TypeScript 兩邊以同一份測試向量驗證一致。
- **替代方案比較**：(a) 每個網址都送後端分析——實作簡單，但等於上傳瀏覽紀錄，否決；(b) 預設 `<all_urls>`——體驗最好，但權限過大，否決。
- **後果**：需維護兩份比對程式碼；以共用測試向量控制漂移。

### ADR-025 擴充功能使用裝置權杖回報事件 — Accepted
- **決策**：擴充功能不使用 Dashboard 的 session cookie。管理者在 Dashboard 產生裝置權杖（只存雜湊、可撤銷、有期限），權限只有 `browser:report`（新增事件），不能讀取任何資料。回報事件一律標 `needs_confirmation` 並有速率限制；只送事件類別、規則與遮蔽後證據，不送網頁內容或 prompt。
- **後果**：權杖外洩的最壞情況是注入待確認事件，不會外洩資料。

### ADR-026 應變建議採引用式檢索（不依賴生成模型）— Accepted
- **背景**：外部 LLM 未整合（ADR-020），且預設不外送資料。
- **決策**：Incident Intelligence 第一版回答由**檢索到的已查證段落＋範本**組成，每句附來源；證據不足時明示「無法確認」。生成式改寫列為選配，需要時沿用 ADR-010 的輸出驗證層。
- **後果**：回答較不流暢，但每句都可追溯；評估聚焦在檢索與引用正確率。

### ADR-027 知識庫檢索先用 PostgreSQL 全文／三元組，不先上向量 — Accepted
- **替代方案比較**：pgvector＋本地 embedding 模型（依賴龐大、需 GPU 或較慢 CPU 推論）；外部 embedding API（違反資料不外送）；pg_trgm＋全文檢索（零新增服務，對中文可用）。
- **決策**：先用 pg_trgm＋全文檢索，以小型標準答案集量測；只有量測顯示不足時才導入向量檢索，並記錄比較結果。

### ADR-028 Agent Supply Chain Guardian 不由後端抓取 GitHub — Accepted
- **決策**：第一版只提供「在 GitHub 頁面送到 Scanner」的捷徑：使用者下載 zip 後上傳，沿用現有 Skill／MCP／程式碼掃描。後端自動抓取需另立 GitHub 專用下載器（allowlist、SSRF 防護、大小限制），列為未來工作。
- **後果**：維持 worker 無對外網路（ADR-017）。

### ADR-029 Web Agent Shield 只做偵測，不做 agent 控制介面 — Accepted
- **決策**：重用 `analyzers/patterns.py` 偵測頁面中疑似間接提示注入並標示證據；不建立「受控 agent 整合介面」，直到有實際使用的 agent。Extension Guardian 若實作，只讀取清單與權限（`management` 為選用權限），不提供停用功能。

### ADR-030 事件資料來源的授權原則 — Accepted
- **決策**：每個來源在 `DATA_SOURCE_REGISTRY` 登錄授權判斷。政府公開文件可收錄摘要與段落（逐筆記錄依據）；新聞只存事實欄位與連結，不存全文；未標示授權的彙整網站（如 ipas-quiz 事件時間軸）只作人工發現索引，不擷取。未知欄位留空，不推測。

### ADR-031 匯入 ipas-quiz 臺灣資安事件時間軸（經營者同意）— Accepted（2026-11-29）
- **背景**：ADR-030 原本將此來源列為「只作人工索引」。2026-11-29 網站經營者以社群私訊回覆同意使用（截圖由專案作者保存於 repo 外；本專案未獨立核對），網站約每週更新一次。
- **替代方案比較**：(a) 維持人工索引——無法提供「同類事件有多少、最近有哪些」的統計；(b) 爬取每則新聞原文——違反新聞著作權、成本高、超出同意範圍；(c) **單頁快照＋事實欄位＋新聞標題與連結**——一次 GET 取得頁面內嵌資料，無爬取。採 (c)。
- **決策**：新表 `kb_incidents`（全域、`cs_app` 只能 SELECT），匯入時驗證封閉詞彙（12 類、4 種查證狀態）與連結必須為 http(s)；5 個類別對應既有發現事項標籤（勒索→ransomware、資料外洩→data_leak、網路釣魚與詐騙→phishing、帳號盜用→credential_exposure、供應鏈與委外→supply_chain），其餘類別只供瀏覽篩選。應變建議只附**描述性計數**與最近 3 起「當事方已證實」事件，明示不代表發生機率。更新以 `python -m app.cli kb-refresh-incidents`（最短間隔 6 天、先驗證再原子寫入、輸出差異摘要），快照變動經 Git 審閱後才提交。
- **後果**：事件內容是第三方彙整，本專案未逐筆查證；計數只反映「被公開報導」的事件，有報導偏差（大型企業、政府機關較易見報）。若經營者撤回同意，刪除快照與資料表內容即可（`kb_incidents` 不被其他表引用）。

### ADR-032 前端維持響應式網頁，不做 PWA — Accepted（2026-11-29）
- **背景**：作者詢問是否改用 PWA。
- **替代方案比較**：(a) 完整 PWA（manifest＋service worker 快取＋推播）；(b) 只加 manifest（可加到主畫面，無快取）；(c) 維持響應式網頁。
- **決策**：採 (c)。理由：多租戶資安資料不應快取在裝置上（共用電腦、登出後殘留）；離線顯示過期風險清單會誤導；推播需經第三方推播服務，違反預設不外送；常駐 service worker 增加攻擊面與 CSP／更新管理成本；主要使用者在電腦前，手機用響應式網頁即可。
- **後果**：無離線與推播。若日後需要「加到主畫面」，採 (b) 且不快取 API 回應。

### ADR-033 帳號安全：一次性連結、NIST 密碼規則、TOTP 兩步驟驗證 — Accepted（2026-11-29）
- **背景**：原本只能由管理者替成員設定密碼（管理者知道別人的密碼），沒有自行改密碼、忘記密碼與兩步驟驗證（SELF_SECURITY_AUDIT K2）。另發現：管理者輸入一個**已存在**的電子郵件時，會在對方不知情下把該帳號加入自己的企業。
- **替代方案比較**：(a) 寄送驗證信——需要 SMTP 服務與寄件網域，違反「預設不外送」且部署成本高；(b) **一次性連結由管理者自行轉交**——零外部服務，連結 token 放在網址 `#` 片段（瀏覽器不會送到伺服器或 Referer），只存 SHA-256；(c) 簡訊驗證碼——需付費第三方、SIM 交換風險。兩步驟驗證：TOTP（RFC 6238，任何驗證器 App）vs. WebAuthn／passkey（更安全但實作與復原流程較複雜，列為未來工作）。
- **決策**：(b)＋TOTP。邀請 24 小時、重設 1 小時、單次使用；已有帳號者接受邀請須輸入**自己的**密碼；管理者只能對比自己低階的成員產生重設連結或重設兩步驟驗證（擁有者例外），不能對自己操作；擁有者救援用伺服器指令 `reset-account`。密碼規則依 NIST SP 800-63B-4 §3.1.1.2（2026-11-29 讀原文）：至少 15 字元（每個 Unicode 碼位算一個）、最多 256、NFC 正規化、不設組合規則、不定期強制更換、整串比對黑名單（SecLists 三份常見／外洩清單中長度 ≥ 15 的 16,051 筆，MIT 授權；加上電子郵件、名稱、系統名稱、整串重複或連續字元）。TOTP 秘密以 AES-256-GCM 加密（金鑰 `CS_MFA_ENCRYPTION_KEY`，關聯資料綁定使用者 ID），同一時間步驟不可重用；10 組備用碼只存雜湊、單次使用；第二步驟 5 分鐘、最多 5 次，失敗也計入登入限流。
- **後果**：沒有寄信，連結需由管理者以可信管道轉交（連結外洩＝對方可以設定密碼，因此有效期短且單次）。未做外洩密碼線上查詢（HIBP 需外送雜湊前綴）。兩步驟驗證預設不強制，只在管理者畫面提醒；尚未提供「企業強制所有管理者啟用」的設定。

### ADR-034 啟用兩步驟驗證的帳號，密碼最短 8 字元 — Accepted（2026-11-29）
- **背景**：作者擔心 15 字元對使用者太麻煩。NIST SP 800-63B-4 §3.1.1.2：只作為多因素驗證一部分的密碼，可以短於 15，但至少 8 字元。
- **決策**：未啟用兩步驟驗證時仍為 15；啟用後可設 8–14 字元。黑名單擴充到 8–14 字元的常見密碼（三份 SecLists 清單各取最常見的 10 萬筆中長度 ≥ 8 者，合計 91,185 筆）。以 `users.password_requires_mfa` 記錄「目前密碼短於 15」。
- **兩步驟驗證被移除時的處理**（否則短密碼會變成唯一保護）：自行停用時必須同時換成 15 字元以上的新密碼；管理者重設成員的兩步驟驗證時，若該成員密碼短於 15，立即登出所有裝置並產生 1 小時有效的重設連結給管理者；在此之前以短密碼登入一律拒絕並提示索取重設連結；伺服器指令 `reset-account --disable-mfa` 也要求 15 字元以上。
- **後果**：使用者有明確誘因啟用兩步驟驗證；代價是多了一個狀態欄位與上述三條保護路徑（皆有測試）。

### ADR-035 依一封真實詐騙信新增「假訂單／扣款錯誤＋私下聯繫客服」規則 — Accepted（2026-11-29）
- **背景**：作者收到一封真實詐騙信（自稱「臺灣知識庫」，聲稱重複訂購與自動續期扣款，要求以 LINE ID 聯繫客服）。系統雖判為高風險，但只是碰巧命中「要求提供帳密」（「信用卡」與「確認」「回覆」同時出現），核心手法完全沒抓到。
- **決策**：在共用規則檔（後端與擴充功能一致）新增：
  - `MSG-BILLING-PRETEXT`（low，訂單／扣款／續約異常說詞）；
  - `MSG-OFFPLATFORM-CONTACT`（low，「聯繫客服」等字後接通訊軟體帳號，排除電子郵件與網域寫法）；
  - `MSG-REFUND-SCAM-PATTERN`（high，前者同時搭配私下聯繫、加 LINE 或付款指示）。
  單一訊號只給 low，因為正常商家也會寫「自動續訂」「加入官方 LINE @xxx」；高風險只在組合出現時給。另外，寄件者顯示名稱也視為品牌宣稱，並新增「臺灣知識庫」品牌（官方網域 tkb.com.tw、tkbgo.com.tw、tkbtv.com.tw，2026-11-29 實際連線核對）。
- **研究誠信**：規則依據是這封真實信，**不是** H2 資料集；但 H2 的 p15（「解除分期付款設定錯誤…ATM…自動扣款」）是先前錯誤分析中已知的漏報，詞彙與新規則重疊。依 ADR-022，H2 修改後由漏報轉為命中**不能當作改善證據**。RESULTS 仍以修改前鎖定的數字為主，修改後的數字只作回歸檢查（正常訊息沒有新增誤報）。真實信件含作者個資，未放入專案；測試只用合成改寫版本。
- **後果**：對這一類詐騙有規則覆蓋，但只驗證過 1 封真實樣本（開發樣本），偵測率未知。品牌清單是人工逐筆維護，無法涵蓋所有被冒用的品牌。已知弱點仍保留：「要求提供帳密」只看關鍵字是否同時出現，不理解句意。

### ADR-036 「要求提供帳密」改為同句、鄰近、非重疊、非否定 — Accepted（2026-11-29）
- **背景**：舊規則只要訊息中**任何地方**同時有動詞（輸入、確認、回覆…）與物件（密碼、信用卡、驗證碼…）就判為高風險。實例：真實詐騙信的「付款方式：信用卡」與遠處的「已確認設定者」被湊成一對；另有實作缺陷——動詞「驗證」是物件「驗證碼」的一部分，正常的驗證碼簡訊會自己命中。
- **決策**（參數放在共用規則檔 `credential_rule`，後端與擴充功能一致）：
  1. 依句子切分（。！？；換行、英文句點加空白）；動詞與物件須在同一句。
  2. 兩者間距不超過 12 個字元，不分先後。
  3. 位於物件字串內部的動詞不算（「驗證碼」不含動詞「驗證」）。
  4. 這一對前方 8 個字元內出現否定詞（不會、不要、請勿、切勿、勿、絕不、不得、never、do not…）則不算。
- **研究誠信**：第 3 點修的是實作缺陷，但它也讓 H2 的已知誤報 b16 消失；第 4 點的否定處理與 H2 錯誤分析指出的方向相同。依 ADR-022，H2 的變化（FP 2→1）**不計為改善證據**；b14（「任何人以訊息要求提供密碼都是詐騙」）仍誤報，**沒有**為它特別調整。
- **後果**：已知會漏的寫法——否定詞和真正的要求在同一句且距離很近（例：「請勿外流驗證碼，並在下方輸入驗證碼」中後半段仍會命中，但「請勿將驗證碼提供給任何人，輸入驗證碼…」若擠在 8 字內可能被誤判為否定）；間距超過 12 字的長句要求會漏報。這些都需要新的保留測試集量測。

### ADR-037 改善任務：完成必須經過驗證，不能勾選 — Accepted（2026-11-29）
- **背景**：發現事項可由分析人員直接把狀態改成「已修補」，等於勾選即視為修好；也沒有負責人、期限與步驟。
- **決策**：
  - 新增 `remediation_tasks`（RLS）：負責人（必須是本企業成員）、優先等級（預設取序位排序）、期限、步驟清單、狀態。
  - 狀態：待處理 → 處理中 → 已提交修補（待驗證）→ 已驗證／驗證未通過；另有接受風險（管理者，須理由與未來的重新檢視日）、誤報（管理者，須理由）、重新開啟。
  - **已驗證只有兩種來源**：(1) 可重新掃描者（程式碼掃描、Skill、MCP，且有關聯資產）——下一次掃描同一資產、產生該發現的工具本次正常執行且未再偵測到，由系統標記；仍偵測到時轉為「驗證未通過」。(2) 無法重新掃描者（訊息、瀏覽器事件）——另一位管理者確認，確認者不得是處理人或提交人，證據標示「人工確認，未經重新掃描驗證」。
  - `PATCH /api/findings/{id}/status` 不再接受「已修補」（409）；勾選步驟只記錄進度。
  - Skill／MCP 稽核加入重新掃描比對（原本只有程式碼掃描）。
  - 預設步驟依模組提供具體動作，不從建議文字硬切（第一版硬切會產生「官方網域：…」這種非動作步驟，截圖檢查時發現）。
- **後果**：沒有關聯資產的程式碼／Skill／MCP 發現事項會走第二人確認；單人企業無法完成第二人確認（只能接受風險或維持未結案），這是刻意的。

### ADR-038 真實威脅情資：先接 165 涉詐網域，未命中不等於安全 — Accepted（2026-11-29）
- **背景**：本地 fixture 情資對真實網域沒有偵測力；外部資料開發集顯示，只靠網址啟發式規則對 96,823 個真實詐騙網域的主要判定召回只有 0.38%（EVALUATION_PROTOCOL §4）。
- **來源比較**：
  | 來源 | 內容 | 授權／條件 | 更新 | 決定 |
  |---|---|---|---|---|
  | 165「遭停止解析涉詐網站」（警政署，data.gov.tw 176455） | 臺灣詐騙網域 | 政府資料開放授權條款第 1 版 | 每月 | ✅ 第一個接入 |
  | 165「詐騙 LINE ID」（data.gov.tw 78432） | LINE ID | 同上 | 不定期 | ⏸ 下一個候選（可補 `MSG-OFFPLATFORM-CONTACT`） |
  | CISA KEV | 已知遭利用 CVE | 美國政府公開資料 | 每日 | ⏸ 需先把相依套件掃描結果對應到 CVE（目前 OSV／Trivy 需離線資料庫） |
  | OSV | 開源套件弱點 | CC BY 4.0 | 持續 | ⏸ 透過 OSV-Scanner 離線資料庫（已支援，需管理者提供） |
  | FIRST EPSS | 弱點被利用機率 | 免費使用、需標示 | 每日 | ⏸ 與 KEV 同時評估 |
  | abuse.ch URLhaus | 惡意網址 | CC0 | 持續 | ⏸ 以惡意程式散布網址為主，與臺灣詐騙情境重疊有限 |
- **決策**：新增唯讀全域表 `intel_feeds`、`intel_domains`（應用程式角色只能 SELECT）；管理者以 `python -m app.cli intel-refresh` 單次下載、驗證格式、整份取代並記錄雜湊；每週排程在超過 4 週時自動更新。訊息分析命中時產生 `INTEL-TW165-DOMAIN`（高、confirmed，證據含來源、期別、網站性質與授權）。**情資未匯入或超過 45 天未更新時，分析結果的限制欄明確寫出「未命中不代表安全」或「已 N 天未更新」**；設定頁顯示情資狀態。
- **研究誠信**：同一來源也是 EVALUATION_PROTOCOL 的時間切分保留集；保留集評估一律關閉情資比對，只評規則本身，否則數字無意義。
- **後果**：只涵蓋「已被警方停止解析」的網域，新出現的詐騙網域在列入前仍會漏掉；瀏覽器擴充功能（離線）尚未使用此情資。

### ADR-039 仿冒網域的編輯距離依長度調整 — Accepted（2026-11-29）
- **背景**：外部評估加入可信負樣本後發現，`URL-LOOKALIKE` 對 4 個字母的品牌名（meta、line、live、post）允許 2 個字的差異，Tranco 前一萬名有 2.38% 被判成仿冒、89 個政府網站中 5 個被判成仿冒（`moea.gov.tw`→meta、`most.gov.tw`→post、`mit.edu`→meta）。
- **決策**：編輯距離上限改為「品牌名少於 8 個字母時 1，否則 2」（`max_edits`／`maxEdits`，後端與擴充功能一致）；同形字骨架比對（`rn`→`m` 等）保留。品牌清單補上官方短網域 `youtu.be`、`amzn.to`、`me.com`、`cloud.microsoft`。
- **研究誠信**：這是依**開發集**負樣本的錯誤調整，修正後的開發集數字（Tranco 誤報 0.32%、政府 1／89、正樣本召回 0.10%）**不是獨立證據**；保留集（115 年 11 月起）才是檢驗。H2、H4、Security Lab 重跑結果不變。
- **後果**：召回也下降（0.38%→0.10%）；這說明網域啟發式在臺灣詐騙網域上的偵測力原本就幾乎都來自會誤報的規則。

### ADR-040 瀏覽器擴充功能使用 165 情資：本機比對，封鎖需使用者明確啟用 — Accepted（2026-11-29，2026-11-30 修訂）
- **背景**：擴充功能原本只有網址啟發式規則（召回 0.10%，見 ADR-039）。165 清單約 9.7 萬個網域，需要決定怎麼送到瀏覽器、用不用 declarativeNetRequest（DNR）封鎖，以及隱私怎麼保證。
- **已查證的 DNR 限制（Chrome 文件）**：`declarativeNetRequest` 權限不需主機權限即可封鎖，但安裝時會顯示警告；動態規則上限 safe 30,000（Chrome 121+）、unsafe 5,000、regex 1,000；`requestDomains` 會一併比對子網域，且必須是 ASCII（punycode）；重新導向需要主機權限。~~Chrome 接受把 `declarativeNetRequest` 放在 `optional_permissions`~~——**這個判斷是錯的**，見下方「修訂（2026-11-30）」：Chrome 文件明列 `declarativeNetRequest` 不能是選用權限。
- **決策（三層）**：
  1. **已知涉詐網域**：`GET /api/browser/intel-bundle`（裝置權杖）下載排序後的網域清單，附 sha256、數量、來源、授權、期別與 `max_age_days`；用 ETag 回 304。擴充功能驗證數量與雜湊後存在本機，每 12 小時同步。預設**只在使用者按下分析時**比對本機清單（不需新權限）；使用者在設定頁勾選並同意後，才以每條規則 1,000 個網域建立封鎖規則（只封鎖 main_frame、sub_frame）。
  2. **網址啟發式**：維持既有規則。
  3. **頁面 DOM 分析**：維持使用者觸發（activeTab），不改變。
- **隱私**：比對完全在瀏覽器內；下載清單時不送任何網址或瀏覽紀錄（E2E 檢查請求內容）。擴充功能沒有要求全站主機權限，也沒有 `declarativeNetRequestFeedback`，所以看不到哪些請求被擋。不主動連線到清單上的網站。
- **規模實測（E2E、本機 Chromium）**：96,709 個網域 → 97 條規則；建立規則 439.5 ms；本機儲存 1.98 MB；之後一般網頁導覽 31 ms。單次量測，不是效能基準。
- **完整性**：sha256 + 數量 + TLS。**沒有數位簽章**：若伺服器本身被入侵，可以發送假清單。清單過期（超過 `max_age_days`）時 popup 顯示「已過期」，但不會自動停用封鎖。
- **後果**：非 ASCII 網域會被跳過（計入 `skipped_non_ascii`）；清單只涵蓋已被警方停止解析的網域；Chrome 線上應用程式商店審查未測試。
- **修訂（2026-11-30，發行前驗收發現）**：
  - **問題**：正式版 manifest 把 `declarativeNetRequest` 放在 `optional_permissions`，但 Chrome 不允許它當選用權限。實測 `chrome.permissions.request({permissions:["declarativeNetRequest"]})` 回錯誤「Only permissions specified in the manifest may be requested」，所以**正式版的自動封鎖根本無法啟用**。測試版卻把它列為必要權限，E2E 全部通過，掩蓋了正式版的問題。
  - **決策**：`declarativeNetRequest` 改為**正式版與測試版都列為必要權限**（安裝時 Chrome 會顯示權限警告）。持有權限**不等於同意**：
    - 自動封鎖預設關閉，安裝後沒有任何封鎖規則；
    - 只有使用者在設定頁勾選並在確認對話框按「確定」後才建立規則；
    - 關閉時實際移除所有 CyberShield 管理的規則（id ≥ 100000），不只改設定值；
    - 12 小時自動同步、瀏覽器重啟、擴充功能更新都以「目前的設定」重新對齊規則，不會把使用者關掉的封鎖重新打開。
  - **移除**：執行期請求與撤銷 DNR 權限的程式（設定頁的權限請求、popup 的「權限已被撤銷」分支）。`management` 仍是真正的選用權限。
  - **不申請**：`<all_urls>`、`history`、`webRequest`、`cookies`、`declarativeNetRequestFeedback`、`declarativeNetRequestWithHostAccess`。
  - **防再發**：E2E 新增「正式版與測試版 manifest 的 API 權限必須完全一致」檢查（測試版只能多出本機 fixture 的主機權限），以及封鎖生命週期測試（`extension/tests/e2e/lifecycle.spec.ts`）。
  - **仍未驗證**：真實 Chrome 安裝時的權限警告文字、Chrome 線上應用程式商店審查、真正從商店更新版本（E2E 以「磁碟上換新版本後重啟瀏覽器」模擬）。

### ADR-041 接受風險會到期、單人企業可延後自我確認、修好的問題再出現會重新開啟 — Accepted（2026-11-29）
- **背景**：ADR-037 刻意要求第二人確認，但單人企業永遠無法結案；接受風險有到期日卻不會到期；已驗證修補的問題在之後掃描再次出現時，會被當成新的發現事項，沒有接回原任務。
- **決策**：
  - **接受風險到期**：讀取任務清單或簡易模式時，`risk_until` 早於今天的任務改回待處理、發現事項重新開啟，並寫入稽核（`task.risk_expired`）。到期前 14 天顯示「接受風險即將到期」。
  - **單人企業自我確認**：只有在租戶內**恰好一位**擁有者或管理者時才允許，且需提交後等待 3 天（`self_attest_cooldown_days`）、說明至少 20 字。任務標記 `self_attested`，畫面顯示「自我確認，未經獨立驗證」，稽核方法記為 `self_attested`。有其他管理者時仍要第二人確認（403）。可重新掃描的項目不適用，仍要重新掃描。
  - **回歸**：已修補的發現事項被重新偵測時，重新開啟原發現事項，任務改為「驗證未通過」並附說明，不產生重複項目。
  - 簡易模式每一類可一鍵替尚無任務的發現事項建立改善任務（`POST /api/dashboard/simple/groups/{key}/tasks`，冪等）。
- **沒有降低的要求**：多管理者企業的第二人確認、可重新掃描項目只能由重新掃描驗證、手動設「已修補」被拒，全部不變。
- **後果**：自我確認不是獨立驗證，只是讓單人企業能留下有冷卻期的紀錄；到期是在讀取時處理，沒有背景排程或通知。

### ADR-042 採用 GitHub Actions CI；保留 ESLint 與 Next.js，不採用 Oxlint／Oxfmt、不做 Vite PoC — Accepted（2026-11-30）
- **背景**：ROADMAP I1–I4 要求先量測再決定工具鏈與框架；專案沒有 CI（G3）。證據見 [`ENGINEERING_MODERNIZATION.md`](ENGINEERING_MODERNIZATION.md)。
- **決策**：
  - **CI**：`.github/workflows/ci.yml` 三個 job（後端、前端、擴充功能）只執行既有檢查與測試；權限 `contents: read`、Action 釘選 commit SHA、每個 job 獨立的 PostgreSQL 服務容器、不使用 repository secret。新增唯讀的研究凍結檢查 `backend/scripts/check_research_freeze.py`。
  - **Lint**：保留 ESLint。Oxlint 快約 70 倍（0.2 秒 vs 14.5 秒），但不支援 2 條現用規則、React Compiler 規則判準不同；省下的時間對 CI 沒有實質影響。
  - **格式化**：不採用 Oxfmt（會產生約 2,900 行純格式變動，沒有對應問題）。
  - **框架**：保留 Next.js，不做 Vite PoC。localhost 量測（載入約 0.1 秒、建置 8 秒、RAM 87 MiB）**沒有觀察到迫切的效能瓶頸**；這不代表已證明 Next.js 比 Vite 快（沒有 Vite 數字）。遷移須重做 CSP nonce 與同源 API 代理並重新做安全驗收。
- **沒有降低的要求**：CSP nonce、安全標頭、CSRF、RBAC、RLS、稽核、擴充功能安全控制、HOLDOUT_FREEZE 與凍結資料集全部不變；沒有產品程式碼變更。
- **後果**：目前是 CI 加上部分安全檢查（ruff `S` 規則、pip-audit、npm audit、研究凍結檢查），**還不是完整的 DevSecOps**：CI 不建置或驗證 Docker image、不跑堆疊模式 E2E 與容器內掃描器（仍在發布檢查表），沒有 SBOM，也沒有 repository 秘密掃描。換行問題見 ADR-043。重新評估條件：出現具體的建置時間、部署形式或資源限制問題時，以 ENGINEERING_MODERNIZATION §4 為基準另做有範圍的 PoC。

### ADR-043 研究凍結雜湊的換行差異：CI 以正規化比對，holdout.py 與凍結紀錄不變 — Accepted（2026-11-30）
- **背景**：保留集凍結值 `rules_version = 70b2c99eeeb931ef`（`external_registry.json` 的 `holdout_freeze`、`HOLDOUT_FREEZE.md`）是 2026-11-29 在 Windows 工作區 `D:\CyberSC` 計算，該工作區的規則檔為 **CRLF**。`.gitattributes` 設 `* text=auto eol=lf`，git 內存與全新 checkout 都是 **LF**。
- **跨平台差異（已實測）**：同一份規則在全新 clone 或 Linux 上算出 `794f02bff4035b2d`；把凍結 commit 上的規則檔轉成 CRLF 後恰為 `70b2c99eeeb931ef`。**規則內容相同，只有換行位元組不同。**
- **目前限制**：`holdout.py` 直接對工作區位元組計算雜湊，所以只有在檔案為 CRLF 的工作區（目前的 `D:\CyberSC`）才會接受凍結版本；在全新 clone、Linux 或 CI 上會以「規則與凍結版本不同」拒絕執行保留集評估。HOLDOUT_FREEZE §3「從 tag 取出凍結版本」若在全新 clone 執行，也會遇到同一問題。
- **決策**：
  - **不修改** `holdout.py`、`HOLDOUT_FREEZE.md`、`external_registry.json`、凍結規則、`fixtures/` 或既有研究結果；凍結值維持 `70b2c99eeeb931ef`。
  - CI 的 `backend/scripts/check_research_freeze.py` 把規則檔換行正規化為 CRLF 後再計算雜湊（因此在任何作業系統都比對同一份**內容**）；v1 資料集正規化為 LF 後比較內容。兩者都是**內容比對，不是逐位元組比對**工作區檔案。
  - 另以固定 commit 驗證：tag `v0.1.0-alpha`（annotated tag `2317374`）必須解析到 `590787d7bc6cab7f0a125a50c95e751c52aa3c05`，凍結內容從該 commit 讀取，不只依賴可移動的 tag。
- **後果**：保留集資料公布後，應在 `D:\CyberSC`（CRLF 工作區）依 HOLDOUT_FREEZE 執行；若要在其他環境執行或修改 `holdout.py` 的雜湊方式，須另立 ADR，且不得在看過保留集結果後決定。實測：乾淨 worktree 與全新 clone 皆通過；在丟棄式 clone 移動 tag、竄改規則或資料集一個字元皆失敗。

### ADR-044 保留 npm 10.9 並強化安裝政策（ignore-scripts）；pnpm 延後 — Accepted（2026-11-30）
- **背景**：評估 npm 與 pnpm 的供應鏈安全、相容性、速度與磁碟（[PACKAGE_MANAGER_SECURITY_EVALUATION](PACKAGE_MANAGER_SECURITY_EVALUATION.md)）。
  - 依賴全部來自 npm registry，全部有 integrity。
  - 只有 extension 的 `esbuild`（以及 macOS 專用的 `fsevents`）有安裝腳本。
  - 開發工作區在 exFAT 上，pnpm 預設的 isolated 模式無法安裝，只能用 hoisted。
- **決策**：
  - `frontend/.npmrc`、`extension/.npmrc` 設 `ignore-scripts=true`。這是 npm 10.9 實際支援的設定，不使用 10.9 會靜默忽略的 `allow-scripts`、`min-release-age`、`allow-remote`。
  - CI 在 `npm ci` 前、Dockerfile 在 `npm ci` 前以 `npm config get ignore-scripts` 斷言政策生效。Dockerfile 一併複製 `.npmrc`。
  - CI 新增 `npm audit signatures`，frontend 與 extension 都是**阻擋**步驟；失敗時預設不合併，不使用全面性的 `continue-on-error`（fail-open）。
    - 本機曾發生、且在 2026-11-30 22:51 重試時仍發生：registry 對 `esbuild@0.28.2` 的 attestation URL 回傳 `text/plain "OK"`，npm 10.9 以 `FETCH_ERROR` 中止。
    - 同日在 GitHub Actions（run 46442485786，ubuntu-24.04，npm 10.9.9）上，extension 驗證成功：48 個套件有 verified registry signatures、25 個有 verified attestations。frontend 為 354 個與 88 個。
    - 這個問題與網路路徑或環境有關，**不視為 registry 已永久修正**。若 CI 再出現 provenance 錯誤：保留日誌、停止合併、調查原因，不得自動恢復 `continue-on-error`。
  - 保留既有 `npm audit --audit-level=high`。lockfile 與依賴版本不變。
  - pnpm 延後採用。重新評估條件見評估文件 §9。
- **理由**：
  - 主觀加權分：Hardened npm 4.10，Hardened pnpm（hoisted）3.93，npm 預設 3.50。
  - 差距小，且對安全分假設敏感：安全分改為 npm 3、pnpm 5 時結果相反。
  - 依最小變更原則選擇 npm。這**不是**認定 npm 比 pnpm 安全。pnpm 另有安裝時強制的 cooldown、exotic 子依賴阻擋、新增腳本時安裝失敗、信任降級防護（未實測降級情境）。
- **後果**：
  - 依賴的安裝腳本不再在安裝時執行；停用 esbuild 腳本後，建置、Vitest 與 E2E 已實測通過。
  - 新加入需要安裝腳本的依賴時，必須以 `npm rebuild <pkg> --ignore-scripts=false` 顯式處理，並記錄於 PR。
  - **限制安裝腳本不能阻止套件在 import、建置、測試或執行時的惡意行為。** 簽章與 provenance 只證明發布來源，不證明內容安全。npm 10.9 沒有 cooldown，改以流程規則處理：升級預設只採發布滿 7 天的版本；安全例外須附 GHSA／CVE、只釘精確版本，並由擁有者在 PR 中核准。

### ADR-045 外部曝險報告匯入與改善前後報告（不執行掃描） — Accepted（2026-12-14）
- **背景**：產品探索（repo 外紀錄）判斷中小企業的瓶頸多半不在「偵測」，而在拿到結果之後：看不懂、不知道誰負責、改了沒有、怎麼證明改好了。台灣弱點掃描採購常見交付「初測／複測中文報告」與固定欄位的弱點清單（弱點名稱、描述、設備名稱、IP/URL、Port、風險等級、修補建議），並要求誤判清單、排除清單與差異報表。CyberShield 已有證據、排序、任務、重新掃描驗證與回歸重開，但只接受程式碼類輸入，SARIF 匯入也不算重新掃描。
- **決策**：
  - 新增 `POST /api/analyses/exposure-import`（module `exposure`、kind `exposure_import`），只解析使用者上傳的報告：nmap XML（`-oX`）與弱點清單 CSV（中英欄位別名，涵蓋常見廠商清單、Nessus 與 Greenbone/OpenVAS CSV；UTF-8 或 Big5）。**系統不執行任何掃描，也不提供對外檢測服務。**
  - 資產必須已記錄授權，且授權範圍文字中要有可辨識的 IP、網段或主機名稱；報告中範圍外的主機不匯入，只計數並寫入稽核紀錄。
  - 同資產、同來源（工具名稱一致）的新報告視為重新掃描，但只有在新報告**涵蓋**該位置（主機在報告中，且 nmap 有掃描該連接埠）卻未再列出時，才標記為已修補並附 rescan 證據。弱點清單複測可另外宣告「有檢測但已無弱點」的主機。範圍外的缺席不代表修好。
  - XML 拒絕實體宣告與含內部子集的 DOCTYPE；沿用既有上傳大小上限。
  - 改善任務可填外部負責廠商（公司名稱與一個聯絡窗口，不存個人識別資料，migration 0013）。
  - `GET /api/assets/{id}/exposure-report`（analyst 以上）：本次新發現、尚未修補、本次驗證已修補、誤判清單（附理由）、接受風險清單（附理由與重新檢視日）、請廠商回覆清單；預設遮蔽內部 IP 末段；每次產生都寫稽核紀錄並附浮水印。前端 `/exposure` 可列印或存成 PDF。
  - 知識庫新增 7 段 CISA #StopRansomware 原文（RDP、SMB、VPN、弱點掃描、對外系統修補），版本改為 2026-12-14.1；H9 評估結果仍對應 2026-11-29.1 的 21 段。
  - 修正既有問題：重新掃描時，已接受風險或標為誤報的發現事項不再被重複建立為新的 open 項目，維持原決定（到期由 ADR-041 處理）。
- **理由**：補上既有閉環的入口（使用者已有的報告）與出口（給老闆、廠商、稽核看的前後報告），而不是自建掃描器；偵測已商品化，主動檢測服務有授權與誤用風險。
- **後果**：
  - 「已修補」只代表同來源的新報告涵蓋且未再列出，不代表主機沒有其他問題；報告頁明確標示。
  - 沒有以真實廠商報告驗證欄位對應；PDF、Excel（xlsx）與 OpenVAS／Nessus 原生 XML 不支援。
  - 未做使用者實測。
  - 改善前後比較以「來源」為單位：每個來源只和自己的上一份報告比較。不同來源的結論可能矛盾（合成演練中 nmap 仍見 5001 開放，廠商複測卻未再列出 NAS 項目），系統並列呈現，不自動調和。
  - ~~位置比對包含連接埠，欄位不一致會產生錯誤的新發現與已修補~~：已由下方合併前審查修正。
- **合併前審查修正（2026-12-14，尚未合併）**：
  - 「已驗證修補」只用於 nmap 服務曝險（較新的同來源 nmap 掃描了該主機與連接埠且不再開放）。弱點清單未再列出時只記錄「同來源未再列出」證據並列為「待確認」，不自動結案；這類任務的驗證方式改為第二人確認。理由：主機或位置有被檢測，不代表同一檢查項目有執行。
  - 報告狀態固定為：本次新發現、未修補、證據衝突、待確認、無法判定、未複測、已驗證修補，另列誤判與接受風險；每一項只屬於一個狀態，摘要數字直接由各區塊項數計算。
  - Finding reconciliation（`analyzers/exposure/reconcile.py`）：同來源前後報告中，缺少連接埠、一份用 IP 一份用主機名稱、弱點名稱相似（固定門檻 0.75）、或 nmap 同埠服務辨識改變時，只標為「可能相同」：新項目設為待確認並附推論證據，舊項目不做缺席判定。不自動合併。
  - 證據語義：發現事項 category 為 exposure（nmap）、vulnerability／misconfiguration／observation（弱點清單的「類型」欄，無此欄時為 vulnerability）。弱點清單的指紋加入來源名稱，不同來源不會合併；nmap 證據不能關閉或對沖弱點清單項目。「證據衝突」只在不同來源對同一規則編號、同一位置結論相反時成立。
  - 匯入安全：拒絕外部 DTD（SYSTEM／PUBLIC）；nmap 只以使用者輸入的目標名稱（type="user"）判斷範圍，PTR 反查名稱不再擴大範圍；弱點清單的「設備名稱」欄不再擴大範圍；不保存範圍外位址（只記數量）；CSV 格式錯誤與超大儲存格回 422；同來源重複匯入同一檔案、或 nmap 掃描時間早於已匯入報告時回 409。
  - 報告的遮蔽只處理內部 IP 末段，報告與 ADR 都明確說明這不是完整去識別化。
- **勘誤 G1（2026-12-15，分支，尚未合併）**：上方「新報告**涵蓋**該位置卻未再列出才標記為已修補」與「nmap 掃描了該主機與連接埠且不再開放」**不足以構成修補證據**，已改為：
  - 只有同來源較新的 nmap 報告**明確回報該連接埠為 closed**（逐埠列出、`extrareasons` 的埠範圍，或唯一一組只有數量、且數量剛好等於未列出埠數的 closed 群組）才標記「已驗證修補」。filtered、無回應、主機離線（`-Pn` 時 nmap 會把離線主機報為 up、所有埠 filtered）、沒有 `scaninfo`、或未掃描該埠，都列為「無法判定」。
  - 發現經過：GOAL V2.2 的 127 案例凍結基準測試在原版本（`a0bf89c`）找到 5 件核心門檻違反（3 件合成、2 件來自隔離實驗室中 nmap 7.99 的真實輸出：離線主機的 8080 被標記為已驗證修補）。原版本 117/127；修補後 123/127、核心違反 0；剩下 4 件是不支援的 Greenbone 25 自訂 CSV（明確拒絕，422）。基準測試為白箱、且同一批案例用於引導修補，**不是**保留集評估。
  - 語意：closed 只代表當次觀測時服務不再開放，不代表底層弱點已修補、主機整體安全或之後不會再開放；證據摘要、改善任務提示、報告限制與畫面說明都改為這個說法（GOAL V3.0）。
  - IPv6：先前涵蓋判斷比較 `[addr]` 與 `addr`，IPv6 項目永遠無法結案（保守但錯誤）；已改為比較位址本身，仍只認 closed。
  - 授權（GOAL V3.0）：授權改為頁內表單，確認前可預覽系統辨識到的匯入範圍（`POST /api/assets/scope-preview`，只解析、不儲存）；管理者可更新授權範圍，稽核紀錄另記 `asset.reauthorize` 與先前範圍。RBAC（admin＋CSRF）與租戶隔離不變。
  - 相容性：上方「涵蓋 Nessus 與 Greenbone/OpenVAS CSV」只是依公開文件寫的欄位別名，**沒有以真實匯出檔驗證**；Greenbone 25 的自訂 CSV（VT Name、數值 Severity）不支援。nmap XML 已用 nmap 7.99 實際輸出驗證。
- **勘誤 IR（2026-12-15，GOAL V3.1 獨立審查，分支，尚未合併）**：
  - IR-01 跨格式證據（已重現）：弱點清單 CSV 的來源名稱由使用者填寫，比對只看工具名稱；CSV 的涵蓋只到主機層級。結果：一份來源名稱填 `nmap`、涵蓋該主機但沒列出連接埠的 CSV，會把 nmap 的開放連接埠自動標成「已驗證修補」。修正：(1) 弱點清單不得以 `nmap`（不分大小寫）為來源名稱，回 422；(2) 「同來源」＝同報告格式＋同名稱，報告的來源分組也加上格式；(3) 複測只比對與新報告同一證據類型的項目：nmap XML 只能以該報告自己的 closed 紀錄結案（`closed_port_observed`），弱點清單只能把項目移到「待確認」（`host_covered`）；名稱、主機涵蓋、項目缺席或既有發現的證據類型都不能單獨構成修補結論。
  - IR-02 驗證語意（已重現）：報告把所有 `remediated` 都列為「已驗證修補」，包括另一位管理者的人工確認與單人企業冷卻期後的自我確認。修正：報告新增「人工確認處置（未經掃描驗證）」區段，只有 nmap closed 證據的項目列為「已驗證修補」；沒有任何掃描或人工紀錄的 `remediated` 列為「無法判定（證據不足）」。改善任務 API 新增 `verification_basis`（scan_observation／second_person／self_attested），任務卡與總覽分開顯示「掃描驗證」與「人工確認」。Exposure 的自動驗證說明改為「新 nmap 報告回報 closed」，不再寫「未再偵測到」。
  - IR-03 觀測可比性（已重現）：缺少掃描時間的 nmap 報告仍會自動結案；先前報告沒有掃描時間時先後順序無從判斷；nmap 記錄為未成功結束（`runstats/finished exit≠success`）的掃描仍採用其 closed；同一位址在報告中出現兩次時，後一筆會覆蓋前一筆。修正：上述情形一律不採用 closed（fail closed），報告列為「無法判定」並寫明原因；較早的 closed 若未在最新同來源報告中再次出現，也列為「無法判定」。nmap 報告不記錄掃描位置，closed 證據說明改為「只代表該次掃描（掃描時間、掃描位置未記錄）」。不新增掃描排程或主動掃描。
  - 測試：新增獨立回歸集合 `tests/integration/test_exposure_ir.py`（13 項）與 2 項解析器單元測試。在 `c90889b` 上 13 項失敗，修正後全部通過。既有 4 個測試的合成 nmap 檔原本沒有掃描時間，已補上 `start`；這是讓測試資料符合實際 nmap 輸出，判定門檻沒有放寬。127 案例凍結基準不變：仍為 123/127、核心違反 0。

### ADR-046 前端改用 React＋Vite＋react-router，採用 Oxlint／Oxfmt，CI 加入映像標頭檢查與秘密掃描 — Proposed（2026-12-14，分支 `refactor/vite-frontend`，尚未合併）
- **背景**：專案負責人在 Unified Development GOAL V2.0 正式要求採用 React＋Vite、Oxlint、Oxfmt。這推翻 [ADR-042](#adr-042-採用-github-actions-ci保留-eslint-與-nextjs不採用-oxlintoxfmt不做-vite-poc--accepted2026-11-30) 的「保留 Next.js、不採用 Oxlint／Oxfmt」。ADR-042 的理由（沒有效能瓶頸、遷移須重做 CSP nonce 與 API 代理）仍然成立；本 ADR 是負責人的選型決定，不是因為出現新的效能問題。量測見 [ENGINEERING_MODERNIZATION §7](ENGINEERING_MODERNIZATION.md#7-2026-12-14-vite-遷移與-oxc-採用adr-046)。
- **選型目的**：降低建置時間、部署體積與執行資源，簡化前端執行環境：正式環境不再需要 Node.js 伺服器，只剩靜態檔與 nginx。統一工具鏈（Vite、Oxc）。**不是**為了解決使用者端效能問題；量測顯示使用者端差異很小，DOMContentLoaded 反而變慢約 10 ms。
- **盤點結果**：31 個前端檔案都是 `"use client"`，沒有 Server Actions、API Routes、SSR 資料讀取或伺服器端 Cookie 存取。Next.js 只負責三件事：`src/proxy.ts` 的每次請求 CSP nonce、`next.config.ts` 的 `/api` 改寫與靜態安全標頭、standalone Node 伺服器。工作階段、CSRF、RBAC、RLS 都在 FastAPI，沒有移到瀏覽器。
- **決策**：
  - **框架**：Vite 8.4.3＋`@vitejs/plugin-react` 6.3.1＋react-router 8.5.4（皆 MIT，固定版本）。網址與頁面不變；`src/lib/router.tsx` 讓既有的 `Link href`、`useRouter`、`usePathname` 呼叫方式不變，頁面邏輯不改。
  - **CSP**：建置結果沒有 inline script，因此改為靜態 `script-src 'self'`，不再需要 nonce 與 `'strict-dynamic'`。這比原本嚴格：DOM 動態插入的 inline `<script>` 現在也會被擋（E2E 已驗證）。`style-src 'unsafe-inline'` 維持不變（理由同 K1）。標頭只有一個來源 `security-headers.mjs`，同時供 `vite preview`（E2E）與 nginx 映像使用。
  - **部署**：前端容器改為 `nginxinc/nginx-unprivileged:1.29-alpine`（NGINX 官方、非 root uid 101），負責靜態檔、SPA fallback、`/api` 同源代理，並只對靜態檔 gzip；API 回應不壓縮，避免 BREACH 類長度洩漏。compose 的唯讀根檔案系統、`cap_drop: ALL`、`no-new-privileges` 不變。
  - **開發模式**：Vite dev server 不送 CSP，因為 Fast Refresh 需要 inline 前導程式。原本 Next.js dev 也放寬為 `'unsafe-eval'`。正式建置與 preview 一律送完整標頭。
  - **Lint**：Oxlint 1.98.0 執行原 `eslint-config-next` 啟用的 TypeScript、React、jsx-a11y、import 規則（45 條）。ESLint 只保留 `eslint-plugin-react-hooks`：React Compiler 規則以官方實作為準，因為 Oxlint 的重新實作判準不同（ENGINEERING_MODERNIZATION §3.1）。`@next/next` 規則隨框架移除。擴充功能第一次有 linter（Oxlint 預設規則；偵測程式刻意比對控制字元，因此關閉 `no-control-regex`、`no-misleading-character-class`）。
  - **格式化**：Oxfmt 0.83.0，`printWidth` 120。格式化是獨立 commit，已列入 `.git-blame-ignore-revs`。lockfile 與擴充功能測試 fixture 不格式化。
  - **CI**：新增 format check、nginx 映像建置與標頭驗證、gitleaks v8.30.0 秘密掃描（官方映像以 digest 固定，掃描完整歷史）。3 個已審查的誤報（引用文獻的 `"key"` 欄位、標示為 E2E 專用的 MFA 金鑰）列在 `.gitleaksignore`。
  - **依賴修補**：`cross-spawn` 7.0.6 升到 7.1.2（GHSA-ghv9-86vm-4v8m，critical，只經由 ESLint 的開發依賴）。main 上也有這個問題，須另外處理。
- **沒有降低的要求**：CSRF（double-submit）、HttpOnly 工作階段、RBAC、RLS、稽核、擴充功能安全控制、`ignore-scripts`、`npm audit signatures`、研究凍結與保留集全部不變；後端與擴充功能的程式邏輯沒有改動。
- **驗證**：前端 E2E 20/20（原 19 項，加上 1 項 nginx 標頭來源檢查）；擴充功能 Vitest 96/96、E2E 30/30；tsc、Oxlint、ESLint、Oxfmt check 皆通過。容器以 uid 101、唯讀根檔案系統執行，實測標頭、SPA fallback 與 `/api` 代理正常。12 張頁面截圖中，8 張與 Next.js 版逐像素相同；4 張的差異經檢查是截圖腳本本身新增資料造成的。
- **勘誤（同日，UI/UX 修正時發現）**：上一行「Oxfmt check 通過」與重跑結果不符。在 commit `b4746ff`（前端程式自 `f5e1568` 後未變）執行 `oxfmt --check .`，`src/app/findings/[id]/page.tsx` 一個檔案不符格式，連續三次結果相同；推測是當時記錄的檢查與實際提交內容不一致，原因未確認。若照原樣推上 GitHub，CI 的 Oxfmt 步驟會失敗。已在 UI/UX 修正的 commit 中重新格式化該檔（只有換行），之後 `format:check` 通過。
- **第二輪驗證（2026-12-14，V2.1 P0）**：
  - 後端完整測試在本分支重跑：278 passed、0 failed（後端程式未修改）。
  - 部署層回歸 `frontend/scripts/verify-deployment.mjs` 對 nginx 容器執行，18/18 通過：
    - 深層連結與重新整理回傳 SPA 與完整標頭。
    - 未登入導向 `/login`，session cookie 為 HttpOnly＋SameSite=Lax，CSRF cookie 可由頁面讀取。
    - 重新整理後 session 保持；缺 CSRF 標頭的寫入請求回 403。
    - 外來 Origin 沒有任何 CORS 授權標頭（後端未啟用 CORS）。
    - 12 MB 請求回 413；未知 API 資源回 JSON 404；正常使用沒有 CSP 違規；登出後 session 失效。
    - 第一次執行時，重新整理那一項因為檢查早於頁面重新驗證 session 而失敗，改為等待標題後通過；不是產品缺陷。
  - **CI 權限檢查**：
    - workflow 層級仍是 `contents: read`，新 job 沒有提高權限，也不使用 repository secret。
    - gitleaks 映像以 digest 固定；checkout 使用 `persist-credentials: false`。
    - nginx 映像檢查只在 runner 本機以 `--read-only`、`--cap-drop ALL` 執行。
    - 每個新步驟對應一個本 ADR 引入的風險：格式漂移、nginx 設定與標頭不一致、秘密進入歷史。
  - **CI 狀態**：新 CI 只在本機逐步演練過，**尚未在 GitHub Actions 執行**，不能視為 CI 已通過。
- **後果與限制**：
  - 未知網址的 HTTP 狀態由 404 變成 200：nginx 一律回 SPA，由前端顯示「找不到這個頁面」。畫面與文字相同，但爬蟲與監控看到的是 200。
  - 所有頁面打包成單一 JS（gzip 約 132 KB，原本每頁約 141–144 KB），沒有依路由分割。
  - DOMContentLoaded 比 Next.js 晚約 10 ms（57–68 ms 對 42–57 ms）。
  - nginx 在啟動時解析 `api` 主機名稱，API 容器必須先可解析，compose 的 `depends_on: service_healthy` 已保證。
  - 架構圖 01／02 仍畫 Next.js 與 CSP nonce，須重新產生。
  - 與 `feat/exposure-advisor`（ADR-045、`frontend/src/app/exposure`）合併時，須把新頁面加入 `src/main.tsx` 的路由表並改用 `@/lib/router`。
  - **回滾**：還原本分支的 commit 即可回到 Next.js；資料庫與 API 沒有變更。
