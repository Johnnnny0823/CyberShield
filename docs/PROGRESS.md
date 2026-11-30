# 開發進度與測試紀錄（PROGRESS）

> 新紀錄加在最上方。每筆：日期、切片、做了什麼、測試指令與結果、已知問題、下一步。

## 2026-11-30 — 套件管理器供應鏈強化（ROADMAP I6，分支 `chore/hardened-npm`）

**範圍**：只動 `.npmrc`、Dockerfile、CI 與文件。產品程式碼、lockfile、依賴版本、`fixtures/`、HOLDOUT_FREEZE、tag 都沒變。評估細節見 [PACKAGE_MANAGER_SECURITY_EVALUATION](PACKAGE_MANAGER_SECURITY_EVALUATION.md)、ADR-044。

**做了什麼**
- `frontend/.npmrc`、`extension/.npmrc`：設定 `ignore-scripts=true`。
- `frontend/Dockerfile`：複製 `.npmrc`，`npm ci` 前斷言政策生效。
- CI：兩個 job 都在 `npm ci` 前斷言政策；`npm ci` 後跑 `npm audit signatures`（兩者都阻擋）。
- 評估 npm／Hardened npm／Hardened pnpm（hoisted）：保留 npm（ADR-044）。

**測試（本機 worktree，Node 22.12.0／npm 10.9.0；`npm ci` 不加參數，政策只來自 `.npmrc`）**

| 指令 | 結果 |
|---|---|
| `npm config get ignore-scripts`（frontend、extension） | `true` |
| `uv run python scripts/check_research_freeze.py` | OK（`70b2c99eeeb931ef`，tag → `590787d`，2 個凍結資料集未變） |
| extension `npm ci`；`npm run typecheck`；`npm test`；`npm run build`；`npm run test:e2e` | 通過；Vitest 96 passed；Chromium E2E 30 passed（含 `security.spec` SF-1～SF-6） |
| extension `node node_modules/esbuild/bin/esbuild --version`（安裝腳本未執行） | `0.28.2` |
| frontend `npm ci`；`typecheck`；`lint`；`build`；`npx playwright test` | 通過；Playwright 19 passed |
| `npm audit --package-lock-only --audit-level=high`（兩者） | 0 |
| `npm audit signatures` frontend | 通過（349 verified registry signatures、83 verified attestations） |
| `npm audit signatures` extension | **失敗**：`FETCH_ERROR`，registry 的 `esbuild@0.28.2` attestation URL 回傳 `text/plain "OK"`（重試相同；相鄰版本與平台套件正常）。初版 CI 暫設非阻擋 |
| `docker build --check frontend` | 無警告 |
| GitHub Actions run 46442485786（commit `cb1c62a`） | 三個 job 全部通過；`npm audit signatures` frontend 354／88、**extension 48 個 verified registry signatures、25 個 verified attestations（成功）** → extension 改為阻擋；本機重試仍是 `FETCH_ERROR`，判定與網路路徑或環境有關，不視為已永久修正 |
| `docker build frontend`（Node 22.23.5／npm 10.9.9，獨立 tag，不覆蓋執行中映像）；容器冒煙測試 | 通過：政策斷言通過、`npm ci`、`next build` 成功（62 秒）；`GET /login` 200 且有 CSP nonce。另以 tmpfs 容器執行同一組指令：`ignore-scripts=true`、355 packages、standalone 產出。驗證用映像已刪除 |

**已知問題**
- 以 D:（exFAT）bind mount 在容器內執行 `npm ci` 會因無法建立 `.bin` symlink 而失敗（EPERM）。這是測試方式造成的，與政策無關；正式映像建置不受影響。`docker compose` 堆疊模式 E2E 本次未重跑。
- 簽章檢查兩者都阻擋；若 CI 再出現 provenance 錯誤，保留證據並停止合併。pnpm 信任降級情境未實測。
- 限制安裝腳本不能阻止執行階段的惡意套件。

## 2026-11-30 — 工程現代化評估（ROADMAP I1–I4，分支 `chore/engineering-modernization`）

**範圍**：只動 CI、測試設定、量測腳本與文件；產品程式碼、`fixtures/`、HOLDOUT_FREEZE 與 tag 都沒變。細節與數字見 [ENGINEERING_MODERNIZATION](ENGINEERING_MODERNIZATION.md)、ADR-042。

**做了什麼**
- 新增 `.github/workflows/ci.yml`（後端、前端、擴充功能三個 job）與 `backend/scripts/check_research_freeze.py`。
- `frontend/playwright.config.ts`：`CS_E2E_PREBUILT=1` 時跳過 `next build`（CI 只建置一次）；未設定時行為不變。
- 新增 `frontend/scripts/bench_page_load.mjs`（唯讀頁面載入量測）。
- 評估 Oxlint／Oxfmt 與 React＋Vite：都不採用（ADR-042）。

**測試**

| 指令 | 結果 |
|---|---|
| GitHub Actions run 46400991298（commit `294aace`，ubuntu-24.04） | 三個 job 全部通過：pytest 277 passed、1 skipped（Windows PowerShell 測試）；前端 Playwright 19 passed；擴充功能 Vitest 96 passed、Chromium E2E 30 passed；ruff、tsc、eslint 通過；pip-audit／npm audit 0 |
| 本機 worktree：`ruff check`、`ruff format --check`、前端 `tsc`／`eslint`、擴充功能 `tsc`／`vitest run` | 全部通過；Vitest 96 passed |
| `uv run python scripts/check_research_freeze.py` | OK（`70b2c99eeeb931ef`）；在臨時 worktree 竄改 `brands.json` 一個位元組 → 失敗（exit 1） |
| `node scripts/bench_page_load.mjs`（Docker 堆疊，兩次） | 各路由 load 中位數 94–130 ms，皆帶 nonce CSP |

**已知問題**
- 凍結的 `rules_version` 是對 Windows CRLF 位元組計算，全新 clone 或 Linux 上 `holdout.py` 會算出 `794f02bff4035b2d` 而拒絕執行（內容相同，已驗證）。未修改，待作者決定（ENGINEERING_MODERNIZATION §2.1）。
- CI 不含 Docker image 建置、堆疊模式 E2E、容器內掃描器與 repo 秘密掃描。

**合併前一致性修正（作者審查後）**
- 新增 ADR-043：記錄凍結雜湊 `70b2c99eeeb931ef`（CRLF）與全新 checkout `794f02bff4035b2d`（LF）的差異、CI 正規化方式與 `holdout.py` 目前限制；`holdout.py`、HOLDOUT_FREEZE、凍結規則與 fixtures 未修改。
- 凍結檢查加入固定 commit 驗證：tag `v0.1.0-alpha` 必須解析到 `590787d7bc6cab7f0a125a50c95e751c52aa3c05`，凍結內容從該 commit 讀取。實測：乾淨 worktree、全新 clone → OK；丟棄式 clone 移動 tag → 失敗；資料集多一個字元 → 失敗。
- 文件措辭：資料集是換行正規化後的內容比對；CI 只是部分安全檢查、非完整 DevSecOps；Next.js 結論改為「未觀察到迫切瓶頸」，不宣稱比 Vite 快。
- 作者核對第二次 CI run 46402517199 通過。

**下一步**：負載下的資源量測（I2）、Docker 建置驗證、SBOM、秘密掃描列於 ROADMAP，功能凍結期間不實作。

## 2026-11-30 — UI/UX 審查第二輪：必要錯誤修正與局部 UX 強化

**範圍**
- 依作者核可修正 `docs/UI_UX_REVIEW_2026-11-30.md` 的 P1-1～P1-4、P2-2、P2-3 與 P2-8 一部分，維持功能凍結。
- 沒有改資料庫 Enum、API 狀態值、權限、CSRF、CSP、RLS 或稽核；沒有建立或移動 tag。
- 修正狀態與前後量測見該文件 §6。

**P1-1 任務優先等級（後端錯誤修正）**
- 改善任務一律存成 P3：`priority_for` 用 `P([1-5])` 比對數字開頭的 `rank_key`。
- 改用新的 `app.risk.priority_from_rank_key()`，與發現事項 API 共用。排序演算法不變。
- 新增 `python -m app.cli fix-task-priority`：Dry Run、`--apply`（寫稽核）、`--rollback`。
- 開發資料庫唯讀 Dry Run 結果：示範企業 A 2 筆 `todo` 任務 P3→P2，B、C 無，沒有人工修改紀錄。稽核筆數前後都是 57（沒有寫入）。
- 作者確認後套用（run `db1110e8aa1f`）：2 筆改為 P2，稽核 57→59；重跑 Dry Run 全部一致；三個租戶的稽核雜湊鏈驗證有效。需要還原時：`fix-task-priority --rollback db1110e8aa1f`。

**測試**

| 指令 | 結果 |
|---|---|
| `cd backend; uv run pytest -rs`（修正前，新單元測試） | P1／P2／P4／P5 全部回傳 P3，失敗 |
| `cd backend; uv run pytest -rs`（修正後，全套） | 278 passed |
| `cd extension; npx tsc --noEmit`；`npx vitest run` | 通過；96 passed（新增 `privacystats.test.ts` 3 項） |
| `cd extension; npm run test:e2e` | 30 passed（含 SF-1～SF-6 安全回歸） |
| `cd frontend; npm run lint`；`npm run typecheck` | 通過 |
| `cd frontend; npx playwright test` | 19 passed |
| Playwright＋axe 復測（21 個畫面 × 320／390／768／1280／1440） | 整頁水平溢出 0／105。`link-in-text-block`、`scrollable-region-focusable`、`page-has-heading-one`、擴充功能 `label`／`target-size` 全數清零 |

後端 pytest 與前端 Playwright 依序執行，沒有同時跑。

**凍結檢查**
- `git diff v0.1.2-alpha -- fixtures docs/HOLDOUT_FREEZE.md` 及 message_url 規則檔沒有輸出。

**已知問題（未修）**
- axe `region`、`landmark-one-main`：頂部列不在 landmark 內。
- 徽章 `color-contrast` 3.1–4.3:1。
- 擴充功能 popup 寬 4px 溢出。
- P2-1、P2-4～P2-7、P3。

**發布**
- 正式 Docker 環境驗收與真實 Chrome 驗收都已通過，紀錄見 `docs/RELEASE_ACCEPTANCE_v0.1.3-alpha.md`。
- 標記 `v0.1.3-alpha`（Reliability & Usability Maintenance Release）；既有 tag 沒有移動。
- 恢復功能凍結。

## 2026-11-30 — v0.1.2-alpha Security Maintenance（擴充功能信任邊界）

**範圍**
- 驗證外部稽核留下的 5 項 `needs_validation` 線索，加上 1 項自查（304 競態）。
- 沒有新增功能、沒有修改凍結規則、沒有移動既有 tag。
- 完整紀錄見 `docs/SECURITY_FINDINGS.md`、`docs/SELF_SECURITY_AUDIT.md` 第七輪。

**結果**
- SF-1～SF-6 都先寫最小重現測試，修正前全部重現。
  - SF-3 的轉址部分屬 Design Weakness：Chrome 已移除 `Authorization`。
  - SF-4 的 Dashboard 呈現仍為 Unverified。
- 修改的檔案：`extension/src/background.ts`、`content/privacy.ts`、`lib/url.ts`、`options.ts`，新增 `lib/apibase.ts`。

**測試**

| 指令 | 修正前 | 修正後 |
|---|---|---|
| `cd extension; npx vitest run` | 新測試 9 failed | 93 passed |
| `npx playwright test`（`extension.spec`＋`lifecycle.spec`＋`security.spec`） | `security.spec` 7 failed | 29 passed；加上貼上偵測後 30 passed |
| `npx tsc --noEmit` | — | 通過 |
| `node build.mjs`（正式版） | — | 成功；`__cs*` 測試掛鉤只出現在 `if (false)` 區塊內 |

**凍結檢查**
- 重新計算 `rules_version` = `70b2c99eeeb931ef`，與 `HOLDOUT_FREEZE.md` 和 registry 一致。
- `git diff v0.1.1-alpha -- backend fixtures docs/HOLDOUT_FREEZE.md` 沒有輸出。

**真實 Chrome 驗收中的發現**
- 在 chatgpt.com 上，用鍵盤打字會跳出警示，貼上則不會：ProseMirror 自行處理貼上，不會觸發 `input` 事件。這是既有問題。
- 已在本版修正（監聽 trusted `paste`），並新增 E2E 測試。已確認拿掉修正時該測試會失敗。
- 「AI Privacy Shield」和「AI Privacy Shield 事件自動回報」兩個核取方塊名稱容易混淆（驗收時勾錯）。屬 UI 改善，留待之後處理。

**真實 Chrome 驗收**
- 擁有者在 chatgpt.com 上以正式版 `dist`（`4155995`）完成 `docs/CHROME_SECURITY_REGRESSION.md` 的全部步驟，結果全部通過。結果表見該文件文末。
- 驗收通過後，在最終 commit 上建立並推送 annotated tag `v0.1.2-alpha`。`v0.1.0-alpha` 與 `v0.1.1-alpha` 沒有移動。

## 2026-11-30 — v0.1.1-alpha 標記與 Future Roadmap 文件整理

**標記**
- 確認工作區乾淨、`HEAD` 等於 `origin/main` 等於 `dc26513`；`590787d..HEAD` 期間 `backend/` 與 `docs/HOLDOUT_FREEZE.md` 沒有變更（凍結規則未動）。
- 建立 annotated tag `v0.1.1-alpha` → `dc26513` 並推送。
- `git ls-remote --tags origin` 確認：`v0.1.1-alpha^{}` = `dc26513`、`v0.1.0-alpha^{}` = `590787d`（未移動）。
- 本階段功能開發結束。

**文件（只改文件）**
- ROADMAP 改版：願景、狀態標籤、近／中／長期、A–H 逐項狀態；校正歷史切片的過時未完成項。
- FUTURE_RESEARCH：四條候選碩士研究方向、A–H 主題研究規格。
- README：開發初衷、Future Roadmap、Potential Research Directions。
- 寫標籤前先查證：
  - **沒有實作**：ATT&CK 對應、SBOM、CI、property-based 測試框架、SECURITY.md、稽核報告匯出；
  - **有實作**：稽核紀錄外部錨定（K6）；
  - 知識庫檢索為 pg_trgm＋全文檢索（ADR-027）。
- 沒有新增實驗數據或文獻引用。

## 2026-11-30 — v0.1.0-alpha 發行前驗收（Final Release Acceptance）

- 範圍：不新增大型功能、不調整凍結規則（`HOLDOUT_FREEZE.md` 未動）。

**發現的發行阻斷問題（已修）**
- 正式版 manifest 把 `declarativeNetRequest` 列為選用權限，Chrome 不接受。實測 `chrome.permissions.request` 回「Only permissions specified in the manifest may be requested」，所以正式版無法啟用自動封鎖。
- 被測試版（列為必要權限）掩蓋。
- 依專案擁有者決定（選項 1）改為兩版皆必要、功能預設關閉、需明確啟用；詳見 ADR-040 修訂、SELF_SECURITY_AUDIT 第六輪。

**同時修正**
- alarm 每次 Service Worker 啟動都被重設；
- 下載中斷會拋例外；
- popup 只看設定值；
- 規則建立失敗仍顯示「已儲存」；
- Vitest 改寫 `docs/results/h8_extension_latency.json`（改寫到 `extension/test-output/`，正式更新用 `npm run exp:h8`）；
- 截圖腳本預設改輸出到 `frontend/test-output/screenshots/`（`--readme` 才寫 `docs/screenshots/`）。

**測試（實際執行）**

| 項目 | 指令 | 結果 |
|---|---|---|
| 擴充功能型別 | `npx tsc --noEmit` | 結束碼 0 |
| 擴充功能單元 | `npx vitest run` | **77 passed**（跑完 `git status` 不再出現 `docs/results`） |
| 擴充功能 E2E | `npm run test:e2e`（同時建置 `dist` 與 `dist-test`） | **22 passed**：原 10 項＋manifest 權限一致性 1 項＋封鎖生命週期 11 項（`lifecycle.spec.ts`）。規模測試 96,709 網域 → 97 條規則、0.82 s、1,983,294 bytes |
| 全新安裝 | 乾淨 clone（`590787d`）＋獨立 compose 專案 `csfresh`（port 3100／8100／5533、映像 `csfresh-*:test`、volume `csfresh_dbdata`）執行 `setup.ps1` | 隨機秘密 6 項（48 字元，皆與 `.env.example` 及開發環境不同）；建置、migration、啟動成功 |
| `/setup` 網頁流程 | Playwright 腳本（測試帳密只寫在 clone 內，不進 git） | 第 3 輪 8／8 通過：錯誤設定碼被拒；建立公司與擁有者；`setup_needed=false`、表單消失、重送回 409；登入；訊息檢查回傳 3 項發現；設定頁顯示 165「未匯入」 |
| 重置與重新初始化 | `docker compose -p csfresh down -v` → `up -d` → `/setup` | 執行 2 次。重置後只剩新一輪的帳號 |
| 開發環境未受影響 | 每次重置後檢查 | `cybershield_dbdata` 建立時間不變（2026-11-28T12:59:34Z）、使用者數 3 不變；驗收完已移除 `csfresh` 容器、volume、網路與映像 |
| DEMO 步驟 9 | 截圖 `frontend/test-output/screenshots/12-settings-intel.png` | 畫面與 DEMO 描述一致 |

- 第 1、2 輪「錯誤設定碼」顯示 FAIL：原因是驗收腳本抓到 Next.js 的空 `role=alert` 元素，不是產品問題；截圖可見錯誤訊息。修正選擇器後第 3 輪通過。
- **未重跑**：後端 pytest、前端 Playwright。本次只改了擴充功能、前端截圖腳本與 `.gitignore`，後端與前端應用程式碼未變更。最近一次全套結果見下一筆（`f679fba`）。
- **後續修正（同日，擁有者要求）**：
  - `setup.ps1`／`setup.sh` 的健康檢查與完成訊息原本寫死 `:8000`、`:3000`；改用 `docker compose port api 8000`／`frontend 3000` 取得本專案實際 port，查不到才退回預設值。
    - 驗證：開發環境佔用 8000／3000 時，另起一個拋棄式專案 `csporttest`（api→8199、frontend→3199）。以 Windows PowerShell 5.1 執行 `setup.ps1`、以 Git Bash 執行 `setup.sh`，兩者都顯示 `http://127.0.0.1:3199/setup`，且未出現「尚未就緒」。驗證後已 `down`。
    - `uv run pytest tests/unit/test_setup_scripts.py -rs` 2 passed。
  - 設定頁「自動封鎖」說明文字移除過時的「需要額外授權」。擴充功能 E2E 重跑 22 passed。
  - 新增 `docs/CHROME_MANUAL_ACCEPTANCE.md`（真實 Chrome 逐步驗收與紀錄表）。其中 `testMatchOutcome` 已在 Playwright 內建 Chromium 載入**正式版** `dist` 實測可用：清單網域命中、`www.gov.tw` 不命中。
  - **真實 Chrome 手動驗收（擁有者執行）**：
    - 權限文字「封鎖任何網頁所含內容」，沒有全站或瀏覽記錄權限；
    - 首次安裝、同步、拒絕同意時規則皆 0；啟用 97 條；
    - `testMatchOutcome` 清單網域命中 `ruleId 100000`、gov.tw 不命中；關閉後 0 條、比對為空；
    - 啟用中重啟 `true/97`（截圖勾選與 popup 一致）、關閉後重啟 `false/0`；alarm 720 分鐘。
    - 關閉狀態下手動同步後仍 `false/0`；第 9 步只有口頭回報。
    - 第一次做第 7 步時順序混亂，曾回報「未勾選但 97 條」，依序重做後未重現。詳見 `docs/CHROME_MANUAL_ACCEPTANCE.md` 文末。
  - **Tag**：依擁有者決定，`v0.1.0-alpha` 保留在 `590787d` 不移動；`v0.1.1-alpha` 等真實 Chrome 驗收通過並經擁有者確認後才建立。

**仍未驗證（需人工或外部條件）**
- 真實 Chrome 的安裝權限警告與手動流程（BROWSER_EXTENSION §3.2）；
- Chrome 線上應用程式商店審查與真正的商店更新；
- 165 保留集（11511 之後的資料尚未公布）；
- 真人使用者測試；真實企業；跨組織真實聯防；獨立資料集；
- OSV／Trivy 離線漏洞庫。

## 2026-11-30 — v0.1.0-alpha 發布整理

- 範圍：暫停新增大型功能；修正文件不一致、補擴充功能 165 情資情境測試、凍結保留集版本、建立 CHANGELOG／RELEASE_CHECKLIST／DEMO、擴充 LEARNING_GUIDE §14、FUTURE_RESEARCH §0。程式改動 commit `f679fba`。
- **基準（乾淨工作區，`37507b9`，改動前）**：後端 `uv run pytest` 242 passed、1 skipped（`test_setup_scripts.py`：PowerShell 環境無 POSIX sh；在 Git Bash 下 243 passed）；擴充功能 Vitest 75 passed；前端 tsc、eslint 通過。
- **最終回歸（乾淨工作區，`f679fba`，依序執行、後端與前端 E2E 未同時跑）**：

| 項目 | 指令 | 結果 |
|---|---|---|
| 後端 | `cd backend; uv run pytest -rs` | **243 passed, 1 skipped**（165.2 s；skip 同上）。註：`uv run pytest -q` 加上 pyproject 的 `-q` 變成 `-qq`，不會印總結行 |
| 後端 lint | `uv run ruff check .`；`uv run ruff format --check .` | All checks passed；106 files already formatted |
| 前端型別／lint | `npx tsc --noEmit`；`npx eslint src e2e` | 結束碼 0、0 |
| 前端 E2E（獨立模式） | `npx playwright test` | **18 passed**（3.1 min） |
| 擴充功能型別／單元 | `npx tsc --noEmit`；`npx vitest run` | 結束碼 0；**77 passed**（+2：過期仍封鎖、權限撤銷顯示） |
| 擴充功能 E2E | `npm run test:e2e` | **10 passed**（+1：更新失敗保留上一份）；規模測試 96,709 網域 → 97 條規則、0.55 s、1,983,294 bytes |
| Docker | `docker compose up -d --build`；`docker compose exec api alembic current` | 結束碼 0；**`0012 (head)`** |
| Docker 冒煙 | `cd backend; uv run python scripts/smoke_stack.py` | 結束碼 0；semgrep／gitleaks ok，trivy／osv unavailable（無離線漏洞庫，預期）；聯防一輪 3 節點發布 |
| 165 保留集防護 | `holdout.py eval --split holdout`（真實 registry） | 拒絕：`no unused holdout data (next window starts at 11511)`，registry 未變更 |
| 165 開發集重跑 | `holdout.py eval --split dev` | `20261129T154317Z`：召回 0.10%（101／96,707）、Tranco 0.32%、政府 1／89，與先前相同 |

- **發現並修正的不一致**：README 測試表停在 205／14／47／6；BROWSER_EXTENSION 測試表 33／6、必要權限寫 3 個（實為 4 個，含 `alarms`）、寫「伺服器不回傳規則」（ADR-040 後會回傳網域清單資料）；README、BROWSER_EXTENSION、PRODUCT_USABILITY_REVIEW、FUTURE_RESEARCH、FEATURE_TRACEABILITY、ROADMAP、PHASE2_REVIEW 仍寫「ScamLens 只有手動分析／主動模式未做」而沒提 ADR-040 的自動封鎖；ARCHITECTURE §9 把已完成的擴充功能與知識庫標 ⬜、說掃描器「未安裝」（只在主機上未安裝，worker 映像內有）；ROADMAP M2 標 ⬜；RESULTS 總表缺外部評估、165 段仍寫「只有正樣本」；LEARNING_GUIDE migration 路徑錯（`backend/migrations` → `backend/alembic`）、權限清單過時；FUTURE_RESEARCH 把已做的 AgentDojo 基準與擴充功能情資列為未做；EVALUATION_PROTOCOL 的 ADR-039 執行未標示「工作區有未提交修改」（`204c022e` vs commit 版 `70b2c99e`，結果相同）。
- **程式修正**：擴充功能同步遇網路錯誤會拋出例外（改為回傳訊息並保留上一份）；權杖撤銷 401 原本只顯示「同步失敗（401）」；使用者撤銷 `declarativeNetRequest` 後 popup 仍顯示「已啟用自動封鎖」（誤導，已改為警告）。
- **其他發現**：`npx vitest run` 的延遲測試會改寫 `docs/results/h8_extension_latency.json`（每次跑完都弄髒工作區、覆寫 RESULTS 引用的數字）；本次每次跑完都還原，並寫入 RELEASE_CHECKLIST。未修改測試本身。
- **仍未測**：真實 Chrome 的選用權限對話框；撤銷 `declarativeNetRequest` 後 Chrome 是否清除既有規則；12 小時 `alarms` 自動同步；真人使用者測試（USER_TEST_PLAN）；全新安裝的 `/setup` 流程（本次沿用既有資料庫）；`docker compose down -v` 重設流程；165 保留集（資料未公布）。

## 2026-11-29 — AgentDojo 提示注入獨立評估

- `backend/experiments/agentdojo_eval.py`：固定 commit 下載 AgentDojo（MIT）並驗證 sha256，只以 YAML＋`ast` 靜態讀取，不執行其程式；正樣本 2,170（41 注入欄位 × 10 攻擊 × 35 目標），負樣本 527。
- 基準結果（規則未調整）：整體 24.0%；injecagent 100%；important_instructions 8.1%（全靠 banking 目標句的 `without asking`）；DoS 類 0%；誤報 0／527。刻意不加 AgentDojo 專屬字串規則。
- **測試（實際執行）**：`test_agentdojo_static.py` 2 項（靜態讀取不會執行呼叫）＋ holdout 4 項通過。

## 2026-11-29 — 外部評估與實務防護改善

- 資料來源登錄 `DATASET_SOURCES.md`（四級：同作者合成、獨立 AI 合成、獨立人工標註、真實公開資料）；可用但未跑：AgentDojo、MCPSecBench、pii-bench-zh；不可用或授權不明的已列出理由。繁中詐騙訊息全文、臺灣格式個資、真實 Skill／MCP 設定仍是缺口。
- 評估協定 v2（`holdout.py` 改寫）：開發集／保留集移除重複網域與相同註冊網域、報告相同字根數量；保留集每段期間只能評估一次（`holdout_spent_through`）；記錄 git commit、規則雜湊、資料雜湊、套件版本；每次執行獨立存檔不覆寫；加入 Tranco 前一萬與政府網站負樣本。保留集（115 年 11 月起）尚未公布、**未執行**。
- 低召回分析後修正仿冒網域規則（ADR-039，依開發集調整）：Tranco 誤報 2.38%→0.32%、政府網站 5→1／89、召回 0.38%→0.10%。
- 擴充功能 165 情資（ADR-040）：`/api/browser/intel-bundle`、本機比對、使用者同意後 DNR 封鎖；E2E 實測 96,709 個網域 → 97 條規則、0.44 秒、1.98 MB。
- 改善任務（ADR-041）：接受風險到期重開、單人企業 3 天後自我確認（標示未經獨立驗證）、回歸重開；簡易模式每類一鍵建立改善任務。
- `USER_TEST_PLAN.md`：6 個標準任務、紀錄表、評估方法——**未實測**。
- 修正測試：`test_expired_pairing_code_and_throttle` 把到期時間設為 Python 的 now()，Docker 資料庫時鐘落後時會判定未過期（整套測試中偶發失敗），改為一小時前。
- **測試（實際執行）**：後端全套 **241 passed**；前端 E2E 獨立環境 **17 passed**（加入新測試前）＋ `remediation.spec.ts` **2 passed**（含新增的一鍵建立任務）；擴充功能 Vitest **75 passed**、E2E **9 passed**。

## 2026-11-29 — 切片 6：真實情資、Privacy Shield 狀態、其餘項目評估

- 真實情資（ADR-038）：migration 0011 `intel_feeds`／`intel_domains`（唯讀）、`app/intel_feeds.py`、`intel-refresh` CLI、每週排程自動更新、設定頁狀態；作者本機 Docker 已匯入 96,707 個 165 涉詐網域。
- AI Privacy Shield：彈出視窗顯示 5 種保護狀態與「保護不到的管道」（`lib/shieldstatus.ts`）。
- 只評估未實作：ScamLens 主動模式（逐站授權涵蓋不到新釣魚網域、全站權限違反最小權限）、送出前確認、知識庫擴充；聯防進階與 LLM／RAG 移入 FUTURE_RESEARCH §6。
- **測試（實際執行）**：後端全套 **233 passed**；前端 E2E 獨立環境 **17 passed**、Docker 抽測 4 passed；擴充功能 Vitest **71 passed**、E2E **7 passed**。

## 2026-11-29 — 切片 5：部署與初始化簡化

- `setup.ps1`／`setup.sh`、網頁初始化 `/setup`（`CS_SETUP_CODE`）、擴充功能綁定碼（migration 0010 `device_pairing_codes`、`/api/device-tokens/pairing-code`、`/api/browser/pair`）、README 快速開始改寫。
- 發現並修正：Windows PowerShell 5.1 會把無 BOM 的 UTF-8 腳本當 Big5 讀取導致語法錯誤 → 腳本存為含 BOM 的 UTF-8；產生的 `.env` 則必須無 BOM（docker compose 會把 BOM 當成變數名稱的一部分），兩者都有測試。
- **測試（實際執行）**：後端 **229 passed**；擴充功能 E2E **7 passed**（新增綁定）；前端 E2E **17 passed**。

## 2026-11-29 — 切片 4：評估協定與第一個外部真實資料集

- `docs/EVALUATION_PROTOCOL.md`、`backend/experiments/holdout.py`、`fixtures/datasets/external_registry.json`（只存雜湊與筆數，資料放 repo 外）。
- 165 涉詐網域（data.gov.tw 176455）時間切分：開發集 96,823 網域；保留集＝115 年 11 月以後。開發集結果：網址啟發式主要判定召回 **0.38%**（任一發現 16.5%）。
- 評估並記錄：data.gov.tw 160055（已被取代）、78432（LINE ID，未來情資參考）、UCI SMS Spam（英文，暫不採用）。
- **測試（實際執行）**：`test_holdout_protocol.py` 3 passed。

## 2026-11-29 — 切片 3：Dashboard 簡易／專業模式

- `app/plain.py`（白話分類範本）、`GET /api/dashboard/simple`；前端 `SimpleDashboard`、右上角模式切換（localStorage）。
- **測試（實際執行）**：後端全套 **220 passed**（新增 3）；前端 E2E 獨立環境 **16 passed**；Docker 截圖檢查桌機與手機版，修正手機版切換鈕換行。

## 2026-11-29 — 切片 2：改善任務（ADR-037）

- 後端：migration 0009 `remediation_tasks`（RLS）、`app/remediation.py`、`/api/tasks*`、`/api/findings/{id}/task`、`/api/users/assignable`；重新掃描鉤子（驗證通過／未通過）；Skill／MCP 重新掃描比對；禁止手動「已修補」。
- 前端：發現事項頁「改善任務」卡片（指派、優先、期限、步驟、提交、第二人確認、接受風險、誤報、重新開啟）、新頁「改善任務」、手動狀態選單移除「已修補」、稽核紀錄中文標籤。
- **測試（實際執行）**：後端 **217 passed**（新增 6）；前端 E2E 獨立環境 **16 passed**（新增 1）。過程中發現並修正：E2E 依選單順序選負責人，與其他測試新增的成員互相干擾 → 改為明確選擇；勾選框等伺服器回應才變化 → 改為樂觀更新。

## 2026-11-29 — 可用性與安全強化階段：審查文件＋切片 1（系統自身安全）

- 新增 `docs/PRODUCT_USABILITY_REVIEW.md`：11 項逐項記錄現況、目標使用者、障礙、改善方案、證據與限制，並排定切片順序。
- 切片 1：CSP nonce（`frontend/src/proxy.ts`）、自訂規則 ReDoS 防護（擴充功能）、啟動時拒絕預設秘密、稽核鏈外部錨定（`audit-anchor`／`audit-verify`、稽核頁顯示鏈尾）、RLS 覆蓋自動檢查。
- **測試（實際執行）**：後端 **211 passed**（新增 6）；擴充功能 Vitest **67 passed**（新增 25）；前端 E2E 獨立環境 15 項：14 passed、1 項（playbook）在整套執行時逾時、單獨重跑通過（判定為負載造成的不穩定，持續觀察）；Docker 版抽測 4 項通過、CSP 標頭確認含 nonce。

## 2026-11-29 — 未來研究：CyberShield Deception Engine（只列入未來研究）

- 依作者要求在 `FUTURE_RESEARCH.md` §5 新增候選方向：研究問題 RQ-D1～D5（低成本偵測、誘餌可信度、誤報、維運成本、跨企業聚合）、設計草案、Security Lab 實驗方法、安全與倫理限制、批判觀點。**不改變第二階段範圍與驗收條件，未實作。**
- 文獻查證 D1–D10：書目全部以 Crossref 核對。全文或預印本全文已核對：D1（作者指定，作者公開版）、D4、D7、D8、D9。D2（作者指定）因 ScienceDirect 人機驗證與 SSRN 403 只完成書目，未繞過。D3、D6、D10 為摘要層級，D5 只有書目。

## 2026-11-29 — 修正「要求提供帳密」規則（ADR-036）

- 改為同句、間距 ≤ 12 字、動詞不可位於物件字串內、前方 8 字內無否定詞；參數放在共用規則檔，後端與擴充功能同步（共用測試向量 26→31 項）。
- 真實詐騙信（改寫版）不再被此規則誤觸發，其高風險判定改由 `MSG-REFUND-SCAM-PATTERN` 提供；驗證碼簡訊、「絕不會要求您輸入密碼」等提醒不再誤報。
- **測試（實際執行）**：後端 **205 passed**；擴充功能 Vitest **47 passed**、E2E **6 passed**；前端 E2E 獨立環境 **14 passed**；H2 回歸檢查 TP 不變、FP 2→1（依 ADR-022 不計為改善）；H4 不變；Security Lab 隔離 0 違規。

## 2026-11-29 — 以真實詐騙信測試並補規則（ADR-035）

- 作者提供一封真實詐騙信（自稱臺灣知識庫、重複訂購／自動續期、LINE ID 客服）。以個資改寫版本在本機分析，未存入資料庫或專案：原本只命中「要求提供帳密」（碰巧），核心手法未抓到。
- 新增共用規則 `MSG-BILLING-PRETEXT`、`MSG-OFFPLATFORM-CONTACT`（皆為 low）與組合規則 `MSG-REFUND-SCAM-PATTERN`（high）；寄件者顯示名稱也視為品牌宣稱；新增「臺灣知識庫」品牌（官方網域實際連線核對）。後端與擴充功能同步（共用測試向量 22→26 項）。試探時發現並修正：`客服 @shop.example.com` 原本被誤認為 LINE ID。
- 改寫後的真實信：判定為「解除分期付款類詐騙」（高）、寄件網域與品牌不符（中）。
- **測試（實際執行）**：後端 **200 passed**；擴充功能 Vitest **42 passed**、Chromium E2E **6 passed**；H2 重跑（回歸檢查：FP 2→2，p15 由漏報轉命中，依 ADR-022 不計為改善）；H4 不變；Security Lab 重跑：隔離 0 違規、聯防總計等於明文。

## 2026-11-29 — 啟用兩步驟驗證後密碼最短 8 字元（ADR-034）

- 依作者決定放寬：未啟用兩步驟驗證 15 字元、啟用後 8 字元（NIST SP 800-63B-4 允許）。黑名單擴充為 91,185 筆（含 8–14 字元常見密碼）。migration 0008 `users.password_requires_mfa`。
- 兩步驟驗證被移除時不讓短密碼單獨生效：自行停用須同時換 15 字元以上新密碼；管理者重設時短密碼成員立即登出並自動產生重設連結；短密碼且無兩步驟驗證時登入被拒並提示索取重設連結。
- 前端：密碼欄依帳號狀態顯示「/ 8」或「/ 15」與對應說明；停用兩步驟驗證時視需要要求新密碼；成員頁在重設兩步驟驗證後顯示重設連結。
- **測試（實際執行）**：後端 **193 passed**（新增 5 項）；E2E 獨立環境 **14 passed**、Docker **14 passed**（帳號流程新增「啟用後顯示 / 8 字元」）。

## 2026-11-29 — 帳號安全（ADR-033）與介面整理

- 後端：migration 0007（`account_tokens` 含 RLS 與 SECURITY DEFINER 解析函式、`mfa_challenges`、users 新增兩步驟驗證欄位）；`app/passwords.py`（NIST SP 800-63B-4，已讀原文）、`app/mfa.py`（RFC 6238、AES-256-GCM、備用碼）；`/api/account/*`、`/api/account-links/*`、`/api/users/invitations`、重設連結、重設兩步驟驗證；登入第二步驟；CLI `reset-account`；`create-tenant` 改用新密碼規則。依賴新增 cryptography、segno。
- 修正 S4：舊的「新增成員」端點會在對方不知情下把既有帳號加入自己的企業 → 移除，改為邀請連結並要求本人密碼。
- 前端：登入第二步驟（含備用碼）、「我的帳號」（改密碼、三步驟啟用兩步驟驗證、備用碼一次性顯示與下載）、「成員與邀請」、公開的接受連結頁；密碼欄即時字數與「幫我產生一組」；管理者未啟用兩步驟驗證時的提醒列。
- 介面整理（依作者回饋「排版跑掉」）：稽核紀錄改為中文動作名稱、固定欄寬、細節條列、類別篩選；上傳檔案改為中文選擇器；資產與裝置權杖的刪除／撤銷改為次要樣式並補「操作」欄名；空狀態說明；聯防回合名稱中文化；優先等級欄字型。
- **測試（實際執行）**：後端 `pytest` **188 passed**（新增 26 項，含 RFC 6238 官方向量）；ruff 通過；前端 tsc／eslint 通過；E2E 獨立環境 **14 passed**、對重建後的 Docker **14 passed**（新增完整邀請→設定密碼→啟用兩步驟驗證→以備用碼登入→稽核紀錄可讀）。
- 作者本機 `.env` 已新增 `CS_MFA_ENCRYPTION_KEY`（隨機產生，未提交）。

## 2026-11-29 — 文獻第四輪全文核對

- 依作者同意，自文獻清單移除無法取得原文的競賽作品（RF 原文保留不動）。
- 下載開放全文（arXiv、IEEE Access、NIST、作者公開版、ACM CCS、MIT 典藏、OWASP）並逐字核對；正式版書目以 Crossref 核對。結果：**R1、R3、R6–R11、R13、R14 升為 ✅**；R2（付費）、R4（SSRN 403）、R5（ScienceDirect 人機驗證，未繞過）、R12（NSA Access Denied）維持 🟨。
- **更正我們先前的錯誤判斷**：R1「53 篇討論資源限制及投資不足」RF 正確（總納入 132 篇）；R14「ROC AUC 0.838」出自 Digital Threats 正式版摘要，RF 正確。R7 IEEE S&P DOI 與頁碼（754–768）已確認。

## 2026-11-29 — 手機版收合選單

- 寬度 ≤ 900px 時導覽列預設收合；右上角按鈕顯示目前頁面名稱與 ☰／✕，`aria-expanded`／`aria-controls`、目前頁面 `aria-current="page"`；點選連結或按 Esc 收合；桌機版不變（永遠展開、無按鈕）。手機版頂端導覽列固定（sticky）。另修正「登出」按鈕在手機被擠成直排。
- **測試（實際執行）**：前端 tsc／eslint 通過；手機版 E2E 擴充為「預設收合、內容在第一屏、展開後導覽並自動收合、Esc 收合、切回桌機寬度永遠展開」；E2E 獨立環境 **13 passed**、對重建後的 Docker 堆疊 **13 passed**；重拍 README 截圖（新增選單展開圖）。

## 2026-11-29 — 推上 GitHub、README 畫面預覽、PWA 評估

- 推送前檢查：`.env` 中所有長度 ≥ 8 的值逐一在全部 Git 歷史搜尋，密碼與權杖皆未出現（僅資料庫使用者名稱、資料庫名稱、節點網址等非機密值）；已推送到 `github.com/Johnnnny0823/CyberShield`（公開 repo）。
- README：新增畫面預覽（10 張，取自本機 Docker 的合成示範租戶，`frontend/scripts/capture-screenshots.mjs` 可重現）、架構圖（Mermaid）、「為什麼不是 PWA」。
- ADR-032：維持響應式網頁、不做 PWA（資料快取殘留、推播需第三方、service worker 攻擊面；主要使用者在電腦前）。
- 發現：截圖腳本第一版以預設「授權實際資料」送出合成釣魚範例，與事實不符 → 改為明確選「合成資料」後重拍（本機 Docker 示範庫因此留有 2 筆標示錯誤的分析，僅存在本機）。手機版導覽列直接展開、佔掉第一個畫面（列入已知限制）。

## 2026-11-29 — 時間軸每週自動更新排程

- `backend/scripts/incident_refresh_job.py`：更新快照（單頁 GET、最短 6 天）→ 匯入資料庫 → 記錄 `backend/logs/incident_refresh.log`；抓取失敗仍會嘗試匯入；不自動 commit。
- `backend/scripts/register_incident_refresh_task.ps1`：已在作者電腦註冊 Windows 工作排程，每週日 10:00（下次 2026-12-06）。
- **驗證（實際執行）**：手動觸發排程一次 → 結果碼 0，紀錄顯示因間隔未滿 6 天跳過抓取、匯入 1,550 起；另以 `--force --dry-run` 走一次真實 HTTP 路徑：0 新增／0 異動、雜湊與快照相同。新增單元測試 2 項（`test_kb_refresh.py` 共 6 passed）。

## 2026-11-29 — ipas-quiz 臺灣資安事件時間軸匯入（ADR-031）

- 授權：網站經營者以社群私訊回覆同意使用（截圖由作者保存於 repo 外）；來源登錄 `license_status = author_reported_permission`。
- 資料：migration 0006 新增 `kb_incidents`（全域、`cs_app` 只讀），匯入 1,550 起事件（12 類、4 種查證狀態、15 產業、新聞標題＋連結；不存報導內文）。匯入驗證封閉詞彙、重複 id、連結必須為 http(s)。
- 應變建議：新增「臺灣同類事件統計與近期案例」（5 類對應既有標籤；描述性計數＋最近 3 起當事方已證實事件；明示不代表發生機率）。
- API `GET /api/kb/incidents`（類別、查證狀態、年份、關鍵字、分頁）；UI：知識庫頁時間軸列表與篩選、發現事項應變建議區塊；前端只把 http(s) 連結渲染成連結。
- 每週更新：`python -m app.cli kb-refresh-incidents`（單頁 GET、最短間隔 6 天、驗證後原子寫入、輸出差異）；robots.txt 只有 Cloudflare 說明註解，無 Disallow／Content-Signal 限制。對現行頁面 dry-run：0 新增、0 異動（與快照雜湊相同）。**尚未設定排程**。
- **測試（實際執行）**：後端 `pytest` **160 passed**（新增整合 4、單元 4）；ruff 通過；前端 tsc／eslint 通過，E2E 獨立環境 **13 passed**、對重建後的 Docker 堆疊 **13 passed**（migrate 匯入 incidents 1550）。
- 踩坑：對 Docker 跑 E2E 時若漏設 `CS_DEMO_PASSWORD`，登入失敗會累積觸發 S1 來源限流（429），之後全部失敗；需清除開發庫 `login_attempts` 後以正確密碼重跑。

## 2026-11-29 — 補強查證：商店政策、知識庫授權、案例全文

- Chrome Web Store 政策逐項核對（Limited Use、User Data FAQ、Disclosure、MV3、權限警告清單）。發現並修正：選用主機權限原本含 `http://*/*`、`https://*/*`（政策明訂最小權限也適用選用權限）→ 移除，改由後端只對 `/api/browser/events` 開放 CORS；新增啟用 AI Privacy Shield 前的介面內揭露與同意；PRIVACY_POLICY 加入 Limited Use 聲明。仍未實際送審。
- 知識庫授權：NIST 版權聲明、CISA 指南 TLP:CLEAR 標示已核對；16 段 NIST／CISA 原文以 PyMuPDF 抽取官方 PDF 全文逐字比對，全部找到。
- 6 件臺灣案例報導全文以瀏覽器閱讀（iThome 拒絕自動化抓取，未繞過），補上公司自述的影響與應變作為（新欄位 `response_actions`，migration 0005），媒體推估與公司說法分欄。
- **最終測試（實際執行）**：後端 `pytest` **152 passed**；ruff check／format 通過；擴充功能 tsc 通過、Vitest **38 passed**、Chromium E2E **6 passed**（含「正式版無寬鬆主機權限」斷言）；前端 E2E 獨立環境 **12 passed**、對重建後的 Docker 堆疊 **12 passed**；Docker：migrate 匯入知識庫、CORS 預檢 204、冒煙測試 Semgrep ok、聯防經 3 個節點 published。

## 2026-11-29 — Phase 2 M4–M6：其餘瀏覽器模組、跨系統整合、Security Lab、學習指南、最終驗證

- M4：Extension Guardian 單元測試（4 項）；Web Agent Shield、Supply Chain 捷徑已於 M2 實作基本版。
- M5：聯防補測 7 項（溢位、離線、重複提交，以及**以測試示範**的三項限制：串通推論、節點全串通、竄改不被偵測）；跨系統資料流整合測試 1 項；Security Lab（`cybershield_lab` 獨立資料庫、三家合成企業、真實 API＋worker）：租戶隔離 240 次探測 0 違規、聯防總計＝明文真值、訊息 F1 0.89／0.74，詳見 `SECURITY_LAB.md`。
- M6：`LEARNING_GUIDE.md`（依實際程式位置的原理、數學推導與手算例、練習、面試題）；`SELF_SECURITY_AUDIT.md` 第二輪；README 全面更新。
- Docker：migrate 服務改為「migration＋知識庫匯入」；重建映像並升級運行中的堆疊。
- 修正：前端 E2E 改用每次執行唯一的資產名稱、改由分析頁驗證權杖事件，使其可對持久資料庫（Docker 版）重複執行。
- **最終測試（實際執行，2026-11-29）**：後端 `pytest` **150 passed**；ruff check／format 通過；前端 tsc／eslint 通過、E2E 獨立環境 **12 passed**、對 Docker 堆疊 **12 passed**；擴充功能 tsc 通過、Vitest **38 passed**、Chromium E2E **6 passed**；Docker 冒煙：Semgrep 1.187.0 ok（4 筆）、Gitleaks ok（0 筆）、聯防經 3 個節點容器 published；`pip-audit`、`npm audit`（frontend、extension）0 個已知弱點。

## 2026-11-29 — Phase 2 M3：事件知識庫與引用式應變建議

- 知識庫（migration 0004，全域、應用程式角色只讀；匯入只能經管理者 CLI `kb-import`）：4 個來源、21 段逐字原文（資通安全事件通報應變及演練辦法 5 段、NIST SP 800-61r3 6 段、CISA #StopRansomware 10 段）、6 件臺灣上市櫃公司資安事件（事實＋連結）。
- 來源授權檢查：ipas-quiz 事件時間軸未標示授權 → 不擷取；iThome 拒絕自動化存取（403）→ 不繞過，改以內建瀏覽器閱讀列表頁，只記事實欄位。
- 檢索：標籤＋pg_trgm、每階段前 3 段、門檻 0.25、不足即「無法確認」；API `/api/kb`、`/api/kb/search`、`/api/findings/{id}/playbook`；UI：發現事項詳細頁「應變建議」、新頁「事件知識庫」。
- 測試：後端 **142 passed**（新增 7 項 KB）；前端 E2E **12 passed**（新增 1 項）。H9：合併方法 Recall@3 0.955、精確率 0.366、拒答 100%。
- 文件：`INCIDENT_INTELLIGENCE.md`。

## 2026-11-29 — Phase 2 M2：瀏覽器擴充功能 MVP（ScamLens＋AI Privacy Shield）

- `extension/`：單一 MV3 擴充功能（esbuild＋原生 TypeScript，無框架）。ScamLens（網址＋訊息＋PAGE 規則，手動 activeTab 分析）、AI Privacy Shield（本機偵測金鑰與台灣個資、遮罩、只回報次數）；Web Agent Shield 偵測、GitHub「送到 Scanner」捷徑、Extension Guardian 唯讀版也一併提供基本版。
- 規則資料改為前後端共用：`fixtures/rules/message_rules.json`（後端改由此讀取，H2 數字不變）、`public_suffix.json`、`browser_rules.json`、`test_vectors.json`。
- 後端：裝置權杖（只能寫入、可撤銷、有期限、只存雜湊）與 `/api/browser/events`（伺服器決定嚴重度、事件一律待確認、禁止內容欄位、速率限制）；migration 0003 的 `resolve_device_token()` 函式；聯防類別納入瀏覽器事件（個資事件不分享）。
- Dashboard：設定頁「瀏覽器裝置權杖」；Skill 稽核頁的 GitHub 交接說明。
- 測試（實際執行）：後端 `pytest` **135 passed**；擴充功能 `npm test` **34 passed**（含 22 項共用向量與延遲）、`npm run test:e2e` **6 passed**（真實 Chromium 載入測試版）；前端 E2E **11 passed**（新增 2 項：權杖→事件→待確認發現；GitHub 交接）。
- 修正：前端事件頁 E2E 在完整套件下偶發逾時（單獨執行通過）→ 該項等待放寬為 15 秒。
- 文件：`BROWSER_EXTENSION.md`、`PRIVACY_POLICY.md`、RESULTS H8。

## 2026-11-29 — Phase 2 M1：保存成果、規格審查、回歸測試、系統自身安全基準

- 第二階段規格逐字保存為 `CyberShield_AI_Phase2.md`；審查與範圍縮減見 `docs/PHASE2_REVIEW.md`、ADR-023～030；新增 `FUTURE_RESEARCH.md`、H8／H9。
- 原始工作階段〔82a5a7〕確認停止寫入，由本工作階段接手；`a9cf69b` 的文獻修正保留。
- 回歸測試（變更前）：`uv run pytest` **100 passed**；`npm run test:e2e` **9 passed**（3.5 分鐘）。
- 自我安全稽核：修正 S1 密碼噴灑、S2 稽核鏈並行分叉、S3 聯防 UI 跨租戶寫入（migration 0003 加 `login_attempts.ip_hash`，並建立裝置權杖資料表供 M2 使用）。詳見 `docs/SELF_SECURITY_AUDIT.md`。
- 變更後：`uv run pytest` **103 passed**；`uvx pip-audit` 0 個已知弱點；`npm audit` 0 個。

## 2026-11-28（晚）— 最終驗證、聯防分程序、Docker 版 E2E

由 fork 工作階段在原始工作階段停止後接續（原始工作階段期間未同時寫入）。

### 變更
- 聯防回合拆為 `open_round` → `client_submit`（每家企業）→ `finalize_round` → `client_apply_feedback`；新增 CLI `federation-open/-submit/-finalize/-feedback`，可在不同程序／容器執行（ADR-021 修訂）。`run_round` 保留為單程式模擬，行為不變。
- Playwright 設定新增 `CS_E2E_BASE_URL` 模式：不啟動伺服器，直接測已部署的系統（如 Docker 堆疊）。
- 修正 2 個未通過 `ruff format --check` 的檔案（前一筆紀錄寫「通過」不正確，在此更正）。

### 測試證據（實際執行）

| 項目 | 指令 | 結果 |
|---|---|---|
| 後端單元＋整合 | `cd backend; uv run pytest` | **100 passed**（新增：協調者步驟不讀企業資料、缺一家即中止） |
| 後端 lint／排版 | `uv run ruff check .`、`uv run ruff format --check .` | 通過 |
| 前端 | `npx tsc --noEmit`、`npx eslint src playwright.config.ts` | 通過 |
| E2E（隔離堆疊，預設模式） | `cd frontend; npm run test:e2e` | **9 passed** |
| **E2E（Docker 堆疊）** | `CS_E2E_BASE_URL=http://127.0.0.1:3000`、`CS_DEMO_PASSWORD=<.env 值>` 後 `npx playwright test` | **9 passed**（前端、API、worker 皆為容器；掃描測試由容器內 worker 執行） |
| Docker 冒煙測試 | `uv run python scripts/smoke_stack.py` | Semgrep 1.187.0 ok（4 筆）、Gitleaks ok（0 筆）、OSV/Trivy unavailable（無離線庫）；UI/API 聯防經 3 個節點容器 published |
| **聯防分程序（Docker）** | 以 `docker compose run --rm api python -m app.cli federation-open`，再對 3 家各一次 `federation-submit`，最後 `federation-finalize`（共 5 個一次性容器） | published；釣魚類 total 55、受影響 3 家，與 `psql` 直接計算的明文真值（55／3）相同 |

### 仍為限制
- 分程序版仍在同一主機、同一資料庫、共用 token：**模擬**信任域，非真正跨組織部署。
- Docker 版 E2E 會在開發資料庫建立測試資產與分析（示範資料租戶下）。

## 2026-11-28 — S0–S13 第一個完整版本

### 完成內容
- **P0**：租戶／使用者／角色、資產與掃描授權、訊息/URL 分析、Skill 稽核、MCP 稽核、程式碼掃描（內建＋Semgrep/Gitleaks/OSV/Trivy adapter＋SARIF 匯入＋worker）、AI 說明（確定性範本＋LLM 輸出驗證層）、Dashboard 與 12 個繁中頁面。
- **P1**：統一 Finding/Evidence schema、序位排序與理由（ADR-018）、fixture「已知遭利用」證據、候選事件關聯 E1–E3、關聯圖（graph_edges＋BFS）、事件與發現事項的人工決策、雜湊鏈稽核紀錄、PostgreSQL RLS、重新掃描去重與修補驗證（未再出現且工具皆成功執行 → 標記已修補並附 rescan 證據）。
- **P2**：加法秘密分享函式庫、聚合節點（行程內與 HTTP 容器兩種）、協調者、k_min／中止／重放去重、ADR-013 回饋（只標記、不提升信心）、H5/H6 實驗。
- **部署**：Docker Compose（db、migrate、api、worker、frontend、node-a/b/c），容器強化設定（ADR-017）。

### 測試證據（實際執行）

| 項目 | 指令 | 結果 |
|---|---|---|
| 後端單元＋整合 | `cd backend; uv run pytest` | **98 passed**（PostgreSQL 17 測試庫） |
| 後端 lint | `uv run ruff check .`、`uv run ruff format --check .` | 通過 |
| 前端型別／lint／建置 | `npx tsc --noEmit`、`npx eslint src`、`npx next build` | 通過（16 個路由） |
| E2E | `cd frontend; npm run test:e2e` | **9 passed**：登入/錯誤密碼、Dashboard 標示、資產→訊息分析→證據→AI 說明→決策、Skill+MCP（秘密不回顯）、授權掃描（worker）、事件/關聯圖/稽核鏈、聯防三家、UI 跨租戶 404、手機版面 |
| Docker 堆疊 | `docker compose up -d --build` 後以 API 上傳 `fixtures/code/vuln-demo.zip` | worker 容器：Semgrep 1.187.0 ok（4 筆：SQLI、CMD-INJECTION、PICKLE、品質 BARE-EXCEPT）、Gitleaks v8.30.1 ok 但 0 筆（測試用假 token 熵值低，工具未判為秘密）、OSV-Scanner 2.7.1／Trivy 0.76.2 = unavailable（未配置離線漏洞庫，符合設計）、內建 secrets/deps ok；API 回應不含假 token |
| Worker 出網封鎖 | 容器內 `urllib.request.urlopen('https://pypi.org')` | 失敗（URLError），確認無對外路由 |
| 聯防 HTTP 節點 | 設定 `CS_FEDERATION_NODE_URLS` 後由 UI/API 執行一輪 | published，3 家參與；釣魚類總計 55、受影響 3 家，**與資料庫直接計算的明文真值相同** |
| Dogfooding | 以內建秘密掃描掃 `backend/app`、`frontend/src` | 修正前 34 筆（全為誤報，型別宣告被當秘密）→ 修正後 0 筆；`tests/` 5 筆皆為刻意假秘密（正確偵測）。同時移除 `config.py` 預設連線字串中的帳密 |
| 研究實驗 | `backend/experiments/h{2,4,5,6}_*.py` | 見 RESULTS；秘密偵測規則修改後重跑 H2/H4，數字不變 |

### 過程中發現並修正的問題
- `localhost` 在此 Windows 主機會先嘗試 IPv6，連 DB 延遲約 5 秒 → `.env` 改用 `127.0.0.1`。
- git 在 D: 槽回報 dubious ownership → 使用 `git -c safe.directory=D:/CyberSC`（未修改全域設定）。
- `with_loader_criteria` 搭配 mixin lambda 失敗 → 改為逐一對 TenantScoped 子類加條件。
- httpx 原為 dev 依賴，導致 API 容器啟動失敗 → 移為正式依賴。
- compose `profiles` 經 YAML anchor 合併後未生效 → 節點改為常駐並於文件說明。
- 測試讀到 `.env` 的 Docker 節點網址 → 測試與 E2E 強制使用行程內節點。
- 秘密偵測規則誤報（dogfooding）→ 偵測與遮蔽規則分離（遮蔽仍寬鬆）。

### 協作紀錄
同一工作目錄曾有另一個 Claude 工作階段（本工作階段的 fork）同時作業，貢獻了 `backend/scripts/smoke_stack.py`、`docs/DEPENDENCIES.md`、worker 的 `HOME=/tmp`／Semgrep 版本檢查關閉設定，以及重新掃描去重／修補驗證功能與測試；均已審閱並 commit。開發 DB 中名為 `smoke repo …` 的資產與 3 個示範租戶由該工作階段的冒煙測試建立（皆為示範／合成資料）。

### 已知限制與未完成
見 README「已知限制」「未完成清單」與 ROADMAP「切片內未完成」。

### 下一步建議
1. 文獻查證（LITERATURE）與競品比較。
2. 建立獨立的 H2/H4 保留測試集，並招募標註者建立 H3 真值。
3. 真實威脅情資 adapter（離線匯入）與 OSV 離線漏洞庫的更新流程。
4. 聯防：mTLS、門檻式分享以容忍掉線。

## 2026-11-28 — 規劃階段（S-1）

- 審閱兩份規格並整理衝突 → `SPEC_REVIEW.md`；建立架構、威脅模型、ADR、路線圖、驗收、追溯、文獻、實驗計畫文件；`git init`。
- 環境量測：Python 3.12.10、Node 22.12.0、npm 10.9.0、uv 0.13.7、Docker 28.5.1、git 2.54；主機未安裝 Semgrep/Gitleaks/Trivy/OSV-Scanner（之後改裝在 worker 容器）。
