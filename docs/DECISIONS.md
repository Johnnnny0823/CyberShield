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
