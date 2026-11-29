# 發布檢查清單（RELEASE_CHECKLIST）

> 適用於 Research Prototype 版本（目前 **v0.1.0-alpha**）。每一項都要**實際執行**並把結果寫進 `docs/PROGRESS.md`；沒做的項目標「未做」，不要勾選。
> 本機注意：git 需加 `-c safe.directory=D:/CyberSC`；**後端 pytest 與前端 Playwright 不要同時跑**（共用 PostgreSQL 容器）。

## 1. 工作區

- [ ] `git -c safe.directory=D:/CyberSC status --short` 沒有輸出（乾淨工作區）。
- [ ] 確認 `.env` 沒有被追蹤：`git -c safe.directory=D:/CyberSC ls-files .env` 沒有輸出。

## 2. 回歸測試（依序執行，記錄指令、通過數與失敗輸出）

| # | 指令 | v0.1.0-alpha 結果 |
|---|---|---|
| 2.1 | `cd backend; uv run pytest`（注意：pyproject 已有 `-q`，再加 `-q` 會連總結行都不印） | 見 PROGRESS |
| 2.2 | `cd backend; uv run ruff check .; uv run ruff format --check .` | 見 PROGRESS |
| 2.3 | `cd frontend; npx tsc --noEmit; npx eslint src e2e` | 見 PROGRESS |
| 2.4 | `cd frontend; npx playwright test`（獨立模式：自建 `cybershield_e2e` 資料庫與 API／worker，約 3–4 分鐘） | 見 PROGRESS |
| 2.5 | `cd extension; npx tsc --noEmit; npx vitest run` | 2026-11-30：tsc 通過、77 passed；v0.1.2-alpha：93 passed |
| 2.6 | `cd extension; npm run test:e2e`（先建置正式版 `dist` 與測試版 `dist-test`，再以真實 Chromium 載入；含 manifest 權限一致性與封鎖生命週期） | 2026-11-30：22 passed；v0.1.2-alpha：29 passed（含 `security.spec.ts`） |
| 2.7 | `docker compose up -d --build`；`docker compose exec api alembic current` 應為 `0012 (head)` | 見 PROGRESS |
| 2.8 | `cd backend; uv run python scripts/smoke_stack.py`（需 `CS_DEMO_PASSWORD` 與 `.env` 相同） | 見 PROGRESS |

- [ ] 2.5 不再改寫研究結果（一般測試寫到 `extension/test-output/`）。要正式更新 H8 數字才跑 `cd extension; npm run exp:h8`，並在 RESULTS 註明。
- [ ] 截圖：`cd frontend; node scripts/capture-screenshots.mjs` 輸出到 `frontend/test-output/screenshots/`（不進 git）；只有要更新 README 截圖時才加 `--readme`（寫入 `docs/screenshots/`）。
- [ ] 跑完後再看一次 `git status`：測試不應留下其他變更。

### 2.9 擴充功能權限（每次改 `extension/build.mjs` 都要做）

- [ ] 正式版與測試版的 `permissions`、`optional_permissions`、`optional_host_permissions` 完全相同；測試版只多 `host_permissions`（本機 fixture）。E2E `test build declares exactly the production permissions` 會檢查。
- [ ] `declarativeNetRequest` 在 `permissions`（Chrome 不允許它當選用權限）；不得出現 `<all_urls>`、`history`、`webRequest`、`cookies`、`declarativeNetRequestFeedback`。
- [ ] 真實 Chrome 手動驗收（`docs/CHROME_MANUAL_ACCEPTANCE.md`，填寫紀錄表）：記錄 Chrome 版本、安裝時權限警告實際文字、啟用／關閉／重啟結果。**E2E 不能取代這一步。** 2026-11-30：擁有者已執行，第 1–8 步通過，第 9 步口頭回報（結果表見 `docs/CHROME_MANUAL_ACCEPTANCE.md` 文末）。

### 2.9.1 擴充功能信任邊界（v0.1.2-alpha 起，每次修改 background／內容腳本／設定頁都要做）

- [ ] `extension/tests/e2e/security.spec.ts` 的 7 項 E2E 與 `extension/tests/security.test.ts` 全部通過。
- [ ] 真實 Chrome 安全回歸驗收（`docs/CHROME_SECURITY_REGRESSION.md`）。**E2E 不能取代這一步。**
- [ ] `docs/SECURITY_FINDINGS.md` 的剩餘風險與實際狀況相符。

### 2.10 全新安裝（拋棄式環境，不得碰開發環境）

- [ ] 在 repo 的乾淨 clone 中，以不同的 compose 專案名、port 與映像標籤執行 `setup.ps1`（例：`COMPOSE_PROJECT_NAME=csfresh`、`COMPOSE_FILE` 加一個覆寫檔改 port 與 image）。`setup.ps1`／`setup.sh` 以 `docker compose port` 取得本專案實際對外的 port 做健康檢查與顯示網址（2026-11-30 修正；之前寫死 `:8000`／`:3000`，平行環境會檢查到開發環境）。
- [ ] `/setup`：錯誤設定碼被拒；建立第一家公司與擁有者；之後 `/api/setup/status` 為 `setup_needed=false`、頁面不再顯示表單、重送回 409；可登入並做一次訊息檢查。
- [ ] 重置只對拋棄式專案：`docker compose -p csfresh down -v`；事後確認 `cybershield_dbdata` 仍在、開發 DB 使用者數不變。
- 2026-11-30：通過（3 輪；細節見 PROGRESS）。

## 3. 誠實性檢查（每次發布都要做）

- [ ] 沒有捏造任何數字：README、RESULTS、PROGRESS、CHANGELOG 的測試數與實驗數字都能對到實際輸出或 `docs/results/` 檔案。
- [ ] 負面結果仍保留：165 開發集 0.38%→0.10%、AgentDojo 24.0%／8.1%／0 of 527、H2 組合未優於文字規則。
- [ ] 沒有為了數字針對測試答案調規則；任何規則修改都附開發集與負樣本的誤報變化（EVALUATION_PROTOCOL §3.6）。
- [ ] 保留集：資料公布前**未執行**；`holdout_spent_through` 仍為 `null`（或與最近一次真實評估一致）；凍結紀錄 `docs/HOLDOUT_FREEZE.md` 與 registry `holdout_freeze` 的 `rules_version` 相同。
- [ ] 沒有用 AI 模擬使用者冒充真人測試；`USER_TEST_PLAN.md` 仍標「未實測」，除非真的做了。
- [ ] 「未測」清單是最新的（README 未完成清單 11、BROWSER_EXTENSION §3 情境表與 §3.2 手動驗收）。

## 4. 文件一致性

- [ ] README「功能狀態」「測試」「已知限制」「未完成清單」與 `docs/ARCHITECTURE.md`、`docs/RESULTS.md`、`docs/BROWSER_EXTENSION.md` 沒有互相矛盾。
- [ ] 擴充功能的描述區分 (a) 手動、使用者觸發的 DOM 分析與 (b) 選用的已知涉詐網域自動封鎖；用 `git -c safe.directory=D:/CyberSC grep -n -E "只在使用者按下|只有手動|主動模式|直接封鎖" -- README.md docs` 檢查，每一處都要能分清 (a)、(b)。
- [ ] migration 數量與 `backend/alembic/versions/` 一致（目前 0001–0012）。
- [ ] `CHANGELOG.md` 有本版條目。

## 5. 展示環境

- [ ] 依 `docs/DEMO.md` 從頭走一次，每一步記錄結果（含截圖時要檢查畫面：zh-TW 標籤、表格不擠壓）。

## 6. 標記與推送

- [ ] `git -c safe.directory=D:/CyberSC tag -a v0.1.0-alpha -m "Research Prototype v0.1.0-alpha"`（只在上面全部完成後）。**專案擁有者決定（2026-11-30）**：既有 `v0.1.0-alpha` 保留在 `590787d` 作為歷史版本，**不移動、不覆寫**。發行前驗收的修正在真實 Chrome 手動驗收通過、擁有者確認後，另建 `v0.1.1-alpha`（`git -c safe.directory=D:/CyberSC tag -a v0.1.1-alpha -m "Research Prototype v0.1.1-alpha"`，再 `push origin v0.1.1-alpha`）。
- [ ] `git -c safe.directory=D:/CyberSC push origin main`；`git -c safe.directory=D:/CyberSC push origin v0.1.0-alpha`。
- [ ] 在 PROGRESS 記下最後的 commit hash。
- [ ] **v0.1.2-alpha（安全維護版）**：
  - 先通過 `docs/CHROME_SECURITY_REGRESSION.md` 的手動驗收，且工作區乾淨，才在最終 commit 上執行 `git -c safe.directory=D:/CyberSC tag -a v0.1.2-alpha -m "Research Prototype v0.1.2-alpha (security maintenance)"`，再執行 `push origin v0.1.2-alpha`。
  - `v0.1.0-alpha`、`v0.1.1-alpha` 不移動。
  - 用 `git ls-remote --tags origin` 確認三個 tag 各自指向原本的 commit。
