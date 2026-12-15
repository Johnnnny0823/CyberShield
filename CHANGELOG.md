# CHANGELOG

格式參考 [Keep a Changelog](https://keepachangelog.com/)；版本號依語意化版本（alpha 期間不保證相容）。

## [Unreleased]

### 修正（分支 `integration/exposure-vite`，GOAL V3.0，尚未發布）
- 外部曝險：只有 nmap 明確回報 closed 的連接埠才算「已驗證修補」（G1，ADR-045 勘誤）；證據、任務提示、報告限制與畫面說明一致，並說明 closed 不代表弱點已修補；「無法判定」區分未回報 closed 與未涵蓋主機；IPv6 可依 closed 結案。
- 授權：頁內表單、確認前預覽匯入範圍、管理者可更新授權範圍並留下稽核紀錄（取代 `prompt()` 造成的死路）。
- 文案：複測提示、格式相容性（Nessus／OpenVAS 未以真實匯出驗證、Greenbone 25 自訂 CSV 不支援）、報告名詞說明。
- 無障礙：選單按鈕名稱包含可見文字、表單標籤關聯、24 px 觸控目標、提示框連結底線。
- 部署：資料庫健康檢查改走 TCP，修正全新安裝時 migrate 因 Postgres 初始化而被拒的競態。
- 測試：新增 Exposure 前端 E2E（closed vs filtered、匯入文字以純文字顯示）與後端回歸測試。

### 修正（GOAL V3.1 獨立審查，分支，尚未發布）
- 外部曝險（IR-01）：弱點清單不得以「nmap」為來源名稱。報告格式不同的證據不會互相產生結案或待確認結論，修補判定只採用 nmap 報告自己的 closed 紀錄。
- 驗證語意（IR-02）：報告把「人工確認處置（未經掃描驗證）」與「已驗證修補」分開列出；任務與總覽顯示驗證依據（掃描觀測、另一位管理者、自我確認）；沒有任何紀錄的已處置項目列為證據不足。
- 觀測可比性（IR-03）：缺少掃描時間、先後順序無法確認、掃描未正常完成，或同一位址重複出現時，不自動判定修補；較早的 closed 未在最新報告再次出現時列為「無法判定」。

### 開發流程（不影響產品行為）
- 新增 GitHub Actions CI（`.github/workflows/ci.yml`）：後端 ruff／migration／pytest／pip-audit、前端 tsc／eslint／build／Playwright E2E、擴充功能 tsc／Vitest（含 SF-1～SF-6）／Chromium E2E；最小權限、Action 釘選 SHA、不使用 secret（ADR-042）。
- 新增研究凍結檢查 `backend/scripts/check_research_freeze.py`（規則雜湊換行正規化、freeze tag 固定 commit `590787d` 驗證，ADR-043）與頁面載入量測腳本 `frontend/scripts/bench_page_load.mjs`。
- CI 為部分安全檢查，尚非完整 DevSecOps（無 Docker image 建置驗證、SBOM、repository 秘密掃描）。
- 評估後保留 ESLint 與 Next.js，不採用 Oxlint／Oxfmt、不做 Vite PoC（`docs/ENGINEERING_MODERNIZATION.md`）。
- 供應鏈強化（ADR-044，`docs/PACKAGE_MANAGER_SECURITY_EVALUATION.md`）：
  - 保留 npm 10.9。`frontend/.npmrc`、`extension/.npmrc` 設 `ignore-scripts=true`。
  - CI 與 Dockerfile 在 `npm ci` 前斷言此政策生效。
  - CI 新增 `npm audit signatures`，frontend 與 extension 都是阻擋步驟。
  - 開發機曾出現 `esbuild@0.28.2` attestation 的 `FETCH_ERROR`；在 CI 上驗證成功。
  - lockfile 與依賴版本不變；pnpm 評估後延後採用。
  - 限制安裝腳本不能阻止執行階段的惡意套件。

## [v0.1.3-alpha] — 2026-11-30 — Reliability & Usability Maintenance Release

驗收紀錄見 `docs/RELEASE_ACCEPTANCE_v0.1.3-alpha.md`。

### 修正（改善任務優先等級，P1-1）

- 改善任務建立時一律存成 P3，與發現事項的 P1–P5 不一致。
  - 原因：`priority_for` 用 `P([1-5])` 比對數字開頭的 `rank_key`，永遠比對不到。
  - 修正：新增 `app.risk.priority_from_rank_key()`，任務與發現事項 API 共用同一個對照。排序演算法、`rank_key` 格式與 HOLDOUT_FREEZE 都不變。
- 新增 `python -m app.cli fix-task-priority`，回填既有任務。
  - 預設 Dry Run；`--apply` 逐筆寫入租戶稽核鏈；`--rollback RUN` 可還原。
  - 只改「仍為 P3、沒有人工改過、未結案」的任務；人工設定、已結案、原因不明的不一致只列出，不覆寫。
  - 開發資料庫經 Dry Run 與作者確認後已套用（示範企業 A 2 筆 P3→P2，run `db1110e8aa1f`）。
- 回歸測試：單元 1 檔、整合 2 檔；修正前失敗。

### 修正（介面，UI/UX 審查第二輪）

- MFA 提示連結改深色、粗體、底線，並加鍵盤焦點外框（P1-2，axe `link-in-text-block` 清零）。
- 手機版整頁不再左右溢出（P1-3）。
  - 事件、掃描、知識庫、設定與裝置權杖的表格改放進可聚焦、有標籤的捲動區。
  - 手機上表格改成左右捲動，不再擠壓欄位；長 JSON 改為換行。
  - 沒有使用 `overflow-x:hidden` 遮蔽內容。
- 擴充功能設定頁（P1-4）。
  - 自訂規則欄位加 label，按鈕樣式統一且加大。
  - 「本機統計」改為空白狀態說明，或「類別／次數」表格。
  - Privacy Shield 的蒐集與回報邏輯不變；SF-1～SF-6 回歸測試仍全數通過。
- 事件與掃描的原始狀態值（`open`、`succeeded` 等）改以繁體中文顯示；API 與資料庫值不變。
- 新增繁體中文 404 頁；明細頁載入失敗時加上標題與說明。跨租戶 404 行為不變。
- 修正狀態與前後量測見 `docs/UI_UX_REVIEW_2026-11-30.md` §6。

### 文件（作品集）

- 架構圖第二輪版面檢查：標籤與箭頭不再重疊；05 圖改寬版並放大字級；新增 `check-collisions.py`；README 加入各媒介可讀性表。

### 修正（介面）

- Dashboard 簡易／專業切換鈕只在總覽頁顯示。原本每頁頂端都有切換鈕，但只有總覽會依模式改變，其他頁看起來像切換無效（`docs/PRODUCT_USABILITY_REVIEW.md` §2）。
  - `cs_view_mode` 的記憶與預設（分析人員為專業、其他角色為簡易）不變；離開總覽再回來仍保留先前選擇。
  - E2E `p0-flow.spec.ts` 新增回歸測試（桌機與手機版）。
  - 沒有修改後端、安全控制、風險判定或凍結的保留集規則。
- 全站簡易／專業雙模式列入 `docs/ROADMAP.md` D13（Planned），本次不實作。

### 文件（雙模式 UX 規劃）

- 新增 `docs/DUAL_MODE_UX_DESIGN.md`：全站 Guided／Expert Mode 設計規劃（設計原則、12 類頁面、AI Privacy Shield 揭露、候選前端架構、安全不變量、候選 UX 指標、Phase 0–5）。只是規劃，未實作、未經真人驗證。
- `docs/ROADMAP.md` D13 連結設計規劃；`docs/FUTURE_RESEARCH.md` 新增 §8 Usable Security 候選方向（不取代 §3 四條主線）；README 新增簡短的 Future UX Vision。
- 只更新文件；未修改安全控制、後端邏輯或凍結的保留集規則。

### 文件

- Future Roadmap 與研究方向整理：
  - `docs/ROADMAP.md` 改版，加入長期願景與狀態標籤（Implemented／Experimental／Planned／Future Research／Pending External Validation）、近／中／長期時程、A–H 主題逐項狀態；
  - 校正歷史切片的過時未完成項（S2、S10），並更新「不做」清單；
  - `docs/FUTURE_RESEARCH.md` 新增四條候選碩士研究方向（研究問題、現有基礎、未解決限制、評估方法）與 A–H 主題研究規格；
  - README 新增開發初衷、Future Roadmap 與 Potential Research Directions。
- 只更新文件，沒有修改程式碼或凍結的保留集規則；研究構想未宣稱為成果或具原創性。

## [v0.1.2-alpha] — 2026-11-30 — Security Maintenance（擴充功能信任邊界）

本版只做安全維護，沒有新增功能。
- 真實 Chrome 安全回歸驗收（`docs/CHROME_SECURITY_REGRESSION.md`）已全部通過，之後才建立 tag。
- 既有的 `v0.1.0-alpha`、`v0.1.1-alpha` 都不移動。
- 擴充功能 manifest 版本仍是 `0.1.0`，與 v0.1.1-alpha 的做法相同。
- 完整證據見 `docs/SECURITY_FINDINGS.md` 與 `docs/SELF_SECURITY_AUDIT.md` 第七輪。

### 安全修正

六項都先在本機重現，再修正。
- **SF-1**：內容腳本只能送 `privacy-config` 和 `privacy-event`。分析、回報、同步、設定變更只接受擴充功能頁的請求（以 `sender.url` 判斷）。
- **SF-2**：`chrome.storage.local` 改為只限受信任的 context（`setAccessLevel`）。內容腳本讀不到 device token 和 API 網址。
- **SF-3**：API 網址必須是 https；http 只允許 loopback（`127.0.0.1`、`localhost`、`[::1]`）。
  - 配對、同步、回報三種請求送出前都會檢查，並且拒絕跟隨轉址。
  - 設定頁不會儲存不安全的網址。
- **SF-4**：`Finding.detail` 不再帶出網頁可控制的解碼主機文字，偵測結果不變。
- **SF-5**：Privacy Shield 的修正：
  - 只接受真實的使用者點擊與輸入（`isTrusted`）；
  - service worker 驗證事件格式，`site` 改由 sender 推導；
  - 每個分頁每 10 分鐘最多 10 筆事件；
  - 模組停用時拒絕所有事件。
- **SF-6**：修正 304 競態。同步進行中關閉自動封鎖時，舊設定不會再把規則裝回去；`applyBlocking` 改為依序執行，並在執行時讀取最新設定。

### 修正：Privacy Shield 偵測不到貼上的內容（真實 Chrome 驗收發現，既有問題）

- 在 chatgpt.com 驗收時發現：用鍵盤打字會跳出警示，但**貼上**的身分證字號不會。
- 原因：ChatGPT 的輸入框（ProseMirror 編輯器）會自行處理貼上，不會觸發 `input` 事件。這個問題在 v0.1.1-alpha 就存在，不是這次安全修補造成的。
- 修正：另外監聽真實的 `paste` 事件（同樣要求 `isTrusted`），在編輯器插入文字後檢查同一個輸入框。
- E2E：模擬會自行處理貼上的編輯器；網頁偽造的 paste 事件不會觸發偵測，真實的 Ctrl+V 會。拿掉修正時這個測試確實會失敗。

### 行為改變

- 已經存了遠端 `http://` API 網址的安裝，會停止同步和回報，直到改成 https。
- 本機開發用的 `http://127.0.0.1:8000` 不受影響。

### 測試

- 新增 `extension/tests/security.test.ts`（16 項）和 `extension/tests/e2e/security.spec.ts`（8 項，含貼上偵測）。
- 修正前：新測試失敗 9 項（Vitest）＋ 7 項（E2E）。
- 修正後：擴充功能 Vitest 93 passed，E2E 30 passed，`tsc` 通過。
- 凍結規則 `rules_version` 仍為 `70b2c99eeeb931ef`；`backend/`、`fixtures/`、`HOLDOUT_FREEZE.md` 自 v0.1.1-alpha 起都沒有變更。

### 剩餘風險（未完全防護）

- 已被控制的 renderer 仍可以在限流範圍內送出格式合法的假 privacy 事件。限流存在記憶體，service worker 重啟就會歸零。
- 警示框不是隔離邊界。
- 情資清單沒有數位簽章。
- 其他 `detail` 來源沒有逐一重審。
- Dashboard 怎麼呈現 `detail` 沒有驗證。
- 設定頁 UI 的 https 限制沒有 E2E，只有函式測試與手動驗收。
- Privacy Shield 仍偵測不到拖放進來的文字，也偵測不到 `<input type=text>`；其他 AI 網站的編輯器只在 E2E 模擬過，沒有逐一實測。

## [v0.1.1-alpha] — 2026-11-30 — v0.1.0-alpha 發行前驗收

Tag `v0.1.1-alpha` 指向 `dc26513`。既有 `v0.1.0-alpha`（`590787d`）**不含**以下修正，依專案擁有者決定保留為歷史版本、不移動。真實 Chrome 手動驗收第 1–8 步通過（`docs/CHROME_MANUAL_ACCEPTANCE.md`）。

### 修正：正式版權限設定錯誤（發行阻斷，已修）

- **原因**：正式版 manifest 把 `declarativeNetRequest` 放在 `optional_permissions`，但 Chrome 不允許它當選用權限，`chrome.permissions.request` 直接失敗。結果正式版的自動封鎖**根本無法啟用**。
- **為何沒被測到**：測試版把它列為必要權限，E2E 全部通過，掩蓋了正式版的問題；`test:e2e` 也只建置測試版，正式版 manifest 檢查讀的是舊檔。
- **修正**（ADR-040 修訂）：
  - 兩版都列為必要權限；
  - 自動封鎖預設關閉，需在設定頁勾選並在確認對話框同意；
  - 關閉時實際移除規則；
  - 自動同步、瀏覽器重啟、擴充功能更新都依目前設定對齊規則，不會重新打開使用者關掉的封鎖；
  - 移除執行期請求／撤銷 DNR 權限的程式。
- **防再發**：
  - E2E 檢查正式版與測試版 API 權限完全一致；
  - `test:e2e` 先建置兩個版本；
  - 新增 11 項封鎖生命週期 E2E：首次安裝、拒絕同意、啟用、關閉、alarm 觸發的自動同步、規則建立失敗、下載中斷、過期、瀏覽器重啟、模擬更新、關閉後重啟。

### 其他修正

- 擴充功能：Service Worker 每次啟動都重建 12 小時 alarm，下次同步會一直被往後推 → 只在不存在時建立。
- 擴充功能：下載中斷（JSON 不完整）會拋例外 → 回報並保留上一份清單。
- 擴充功能：popup 與設定頁改為顯示**實際生效的規則數**，設定與規則不一致時警告；規則建立失敗時不再顯示「已儲存」。
- 測試：Vitest 不再改寫研究結果 `docs/results/h8_extension_latency.json`（一般測試寫到 `extension/test-output/`；正式更新用 `npm run exp:h8`）。
- 安裝：`setup.ps1`／`setup.sh` 的健康檢查與完成訊息原本寫死 `:8000`／`:3000`，平行環境（不同 compose 專案與 port）會檢查到另一套已在跑的服務而誤判就緒；改以 `docker compose port` 取得本專案實際 port。
- 擴充功能：設定頁「自動封鎖」說明文字原本寫「需要額外授權」（權限改為必要後已不正確），改為「預設關閉…取消勾選會立即移除」。
- 測試：`frontend/scripts/capture-screenshots.mjs` 預設輸出到 `frontend/test-output/screenshots/`；只有 `--readme` 才更新 `docs/screenshots/`。

### 驗收結果

- 擴充功能：`tsc` 通過；Vitest 77 passed；E2E 22 passed。
- 全新安裝（獨立 compose 專案 `csfresh`，獨立 DB 與 volume）：
  - `setup.ps1` 產生隨機秘密、建置映像、migration；
  - `/setup` 網頁流程（錯誤設定碼被拒、建立第一家公司與擁有者、之後 `/setup` 關閉且重送回 409）；
  - 登入、訊息檢查、設定頁顯示 165「未匯入」。
  - 重置（`down -v`）後重新初始化共 3 輪，皆通過。開發環境的 DB、volume、`.env` 與使用者未受影響。

## [v0.1.0-alpha] — 2026-11-29 — Research Prototype

第一個標記版本。定位：**個人資安研究原型**（非商業產品），目標是可展示、可理解、可驗證，並誠實揭露限制。本版起暫停新增大型功能。

### 包含的功能（截至 `37507b9`，加上本版的修正）

- **平台**：FastAPI＋SQLAlchemy＋Alembic（migration 0001–0012）、PostgreSQL 17 RLS 租戶隔離、RBAC、CSRF、argon2id、TOTP 兩步驟驗證、邀請／重設連結、雜湊鏈稽核紀錄（外部錨點）。
- **分析**：訊息／URL 靜態分析（繁中＋英文規則、IDN、仿冒網域）、AI Skill 與 MCP 設定稽核、授權原始碼與依賴掃描（worker 容器內 Semgrep、Gitleaks；OSV-Scanner、Trivy 需離線漏洞庫）。
- **決策**：統一 Finding／Evidence、證據導向序位排序、事件關聯與關聯圖、確定性範本說明（外部 LLM 未整合）、引用式應變建議（21 段官方原文、6 件案例、1,550 起臺灣事件時間軸）。
- **改善任務**：完成須經重新掃描或第二人確認（ADR-037）；接受風險到期重開、單人企業 3 天冷卻後自我確認、回歸重開、簡易模式一鍵建立任務（ADR-041）。
- **真實情資**：165 涉詐網域（警政署，ADR-038）；擴充功能同步清單並可選用 declarativeNetRequest 封鎖（ADR-040）。
- **瀏覽器擴充功能**（Chrome MV3，本機載入、未上架）：ScamLens（使用者按下時的頁面分析）、AI Privacy Shield、Web Agent Shield（偵測）、Supply Chain 捷徑、Extension Guardian（唯讀）。
- **聯防研究原型**：3 家合成企業、n-of-n 加法秘密分享、3 個聚合節點（單機模擬）。
- **評估**：評估協定 v2（T1–T4、保留集只用一次、不覆寫）、資料來源登錄、165 開發集、AgentDojo 基準、H2／H4／H5／H6／H8／H9、Security Lab。

### 本版新增／修正（v0.1.0-alpha 發布整理）

- **擴充功能**：`syncIntel` 在網路錯誤時回傳明確訊息而不是拋出例外；401 顯示「裝置權杖無效或已撤銷」；所有更新失敗都保留上一份已驗證的清單與封鎖規則。
- **擴充功能**：使用者在 `chrome://extensions` 撤銷 `declarativeNetRequest` 後，popup 不再顯示「已啟用自動封鎖」，改為警告「目前不會封鎖」（原本會誤導）。（**2026-11-30 已被取代**：`declarativeNetRequest` 改為必要權限，無法單獨撤銷；見上方 Unreleased）
- **測試**：擴充功能 E2E 新增更新失敗情境（網路錯誤、401、404、雜湊不符）；Vitest 新增過期仍封鎖、權限撤銷顯示 2 項；holdout 新增凍結版本檢查 1 項。
- **評估**：保留集評估版本凍結（`docs/HOLDOUT_FREEZE.md`、registry `holdout_freeze`）；`holdout.py` 在規則雜湊與凍結版本不同或工作區有未提交修改時拒絕執行，且不消耗窗口。
- **評估**：凍結版本在乾淨工作區重跑 165 開發集（`20261129T154317Z`），結果與先前紀錄完全相同；修正先前紀錄未標示「工作區有未提交修改」。
- **文件**：區分 (a) 手動、使用者觸發的 DOM 分析與 (b) 選用的已知涉詐網域自動封鎖；校正 README、ARCHITECTURE、RESULTS、ROADMAP、BROWSER_EXTENSION 中過時的狀態與測試數字；新增 `RELEASE_CHECKLIST.md`、`docs/DEMO.md`；FUTURE_RESEARCH 新增五類後續研究總覽；LEARNING_GUIDE 新增 §14（混淆矩陣、資料洩漏、165、AgentDojo、DNR、核心技術索引）。

### 保留的負面結果（不為數字調整規則）

- 165 涉詐網域（只看網域，開發集）：主要判定召回 **0.38% → 0.10%**（ADR-039 修正誤報後）。
- AgentDojo：整體 **24.0%**、important_instructions **8.1%**、正常欄位誤報 0／527。
- H2 組合條件沒有優於只用文字規則（同作者合成資料）。

### 已知限制（摘要，完整見 README）

- 真實 Chrome 的選用權限對話框、撤銷後規則是否清除、12 小時自動同步：**未測**。（2026-11-30：自動同步與生命週期已以 E2E 驗證；真實 Chrome 安裝警告仍未測）
- 情資清單沒有數位簽章。
- 沒有真人使用者測試（`USER_TEST_PLAN.md` 未實測）。
- 聯防是單機模擬；不具差分隱私；不防惡意參與者。
- 外部 LLM 未整合。
- 165 保留集（115 年 11 月起）尚未公布、尚未評估。
