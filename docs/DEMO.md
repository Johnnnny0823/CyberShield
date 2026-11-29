# 展示環境與 Demo 流程（DEMO）

> Research Prototype v0.1.0-alpha。目標：在一台裝有 Docker Desktop 的電腦上，**可重複**地把系統帶到同一個展示狀態，並用約 15 分鐘走完主要功能。
> 畫面上所有企業、資產、發現事項都是標示「示範資料」的合成資料；事件時間軸是公開新聞彙整。**不要把示範環境當成真實企業資料使用。**
> 每一步的實際驗證結果見本文最後的「驗證紀錄」。

## 1. 啟動（可重複）

需要：Windows／macOS／Linux＋Docker Desktop（已開啟）、Node 22（只有擴充功能需要）。

1. 第一次安裝（產生隨機密碼的 `.env` 並啟動；已有 `.env` 時沿用，不會覆蓋）：

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup.ps1
   ```

   macOS／Linux：`sh setup.sh`。

2. 之後每次展示前（重新建置並啟動，等 API 健康）：

   ```powershell
   docker compose up -d --build
   ```

   ```powershell
   docker compose ps
   ```

   `api` 應顯示 `healthy`；`migrate` 服務會自動套用 migration 並匯入知識庫後結束。

3. 確認資料庫版本：

   ```powershell
   docker compose exec api alembic current
   ```

   應顯示 `0012 (head)`。

4. 建立示範資料（三家示範企業；已存在則略過，可重複執行）：

   ```powershell
   docker compose exec api python -m app.cli seed-demo
   ```

   密碼是 `.env` 的 `CS_DEMO_PASSWORD`（留空時會隨機產生並**只顯示一次**，請記下來）。帳號：`owner@demo-a.test`、`owner@demo-b.test`、`owner@demo-c.test`。

5. （選用）冒煙測試：登入、授權掃描、worker 執行掃描器、跑一輪聯防：

   ```powershell
   cd backend; uv run python scripts/smoke_stack.py
   ```

   需先在同一個 PowerShell 設定 `$env:CS_DEMO_PASSWORD` 為 `.env` 中的值。

## 2. 展示流程（約 15 分鐘）

| 步驟 | 畫面 | 要講的重點 |
|---|---|---|
| 1 | 開啟 <http://127.0.0.1:3000/login>，以 `owner@demo-a.test` 登入 | 畫面上方標示示範資料；未啟用兩步驟驗證會提醒 |
| 2 | 首頁資安總覽，右上角切換「簡易／專業」 | 簡易模式用四個問題白話說明（什麼風險、為何重要、怎麼做、怎麼確認）；專業模式看規則代碼與排序理由 |
| 3 | 「訊息／URL 檢查」貼上下方的合成釣魚訊息 | 每個發現都有證據與規則代碼；分析不連網、不展開網址；**未命中不代表安全** |
| 4 | 開啟一筆發現事項 | 證據（事實／推論）、排序理由、引用官方原文的應變建議；找不到來源時顯示「無法確認」 |
| 5 | 在發現事項建立改善任務 →「改善任務」 | 勾完步驟不會變成「已修補」；必須重新掃描或第二人確認（ADR-037）；單人企業 3 天後自我確認並標示未經獨立驗證（ADR-041） |
| 6 | 「事件知識庫」時間軸 | 1,550 起臺灣公開事件（第三方彙整、未逐筆查證） |
| 7 | 「事件與關聯」 | 候選事件與關聯圖（推論，需人工確認） |
| 8 | 「企業聯防」開一輪 | 三家合成企業、加法秘密分享；**單機模擬**、不具差分隱私 |
| 9 | 「設定」看 165 情資狀態 | 96,707 個警政署公告網域；過期或未匯入時明確警告 |
| 10 | （選用）擴充功能，見 §3 | 頁面內容分析是手動的；已知涉詐網域封鎖是選用的自動功能 |

合成釣魚訊息（專案自寫，`.example` 網域不會解析）：

```text
【帳戶異常通知】您的帳戶將於今日 23:59 停用，請立即點擊 https://secure-login-verify.example/tw 驗證身分並輸入網路銀行密碼，逾時將無法恢復。
```

## 3. 擴充功能（選用）

1. 建置：

   ```powershell
   cd extension; npm ci; npm run build
   ```

2. Chrome →`chrome://extensions`→開啟開發人員模式→「載入未封裝項目」選 `extension/dist`。
3. Dashboard「設定 → 瀏覽器裝置權杖」按「產生綁定碼」，在擴充功能設定頁輸入 8 碼按「用綁定碼連線」，再按「立即同步情資」。
4. 在任一頁按工具列圖示 →「分析此頁」：這是**手動、使用者觸發**的 DOM 分析（`activeTab`）。
5. 設定頁勾選「自動封鎖清單上的網站」、按「儲存」，在確認對話框按「確定」：這是**預設關閉、需明確啟用的自動封鎖**（declarativeNetRequest），只擋 165 清單上的網域，擴充功能看不到瀏覽紀錄。設定頁下方會顯示實際建立的規則數；取消勾選再儲存會立即移除規則。

安裝時 Chrome 會顯示 `declarativeNetRequest` 的權限警告：它不能當選用權限（ADR-040 修訂）。取得權限不等於啟用，安裝後沒有任何封鎖規則。

**未測**：真實 Chrome 的安裝權限警告與上述流程（E2E 用 Playwright 內建 Chromium 與測試版，manifest 權限已與正式版一致）。展示前請先依 `docs/BROWSER_EXTENSION.md` §3.2 自己在真實 Chrome 走一次。

## 4. 結束與重設

- 停止但保留資料：`docker compose down`
- **完全重設（會刪除所有資料，無法復原）**：`docker compose down -v`，再從 §1 步驟 2 開始；`.env` 保留時密碼不變，示範資料需重新 `seed-demo`，165 情資需重新 `intel-refresh`（見 README）。
- 檢查畫面：`cd frontend; node scripts/capture-screenshots.mjs`（需 `CS_DEMO_PASSWORD`），輸出到 `frontend/test-output/screenshots/`、不進 git；要更新 README 截圖才加 `--readme`。

## 5. 驗證紀錄

2026-11-30（v0.1.0-alpha，commit `f679fba`），作者電腦（Windows 11、Docker 28.5.1）實際執行。**沿用既有資料庫與 `.env`**，不是全新安裝。

| 步驟 | 結果 |
|---|---|
| §1-1 `setup.ps1` | 以 `-NoStart -EnvPath <暫存檔>` 驗證：產生 18 行、無 `change-me` 範例值；再執行一次顯示「已存在…沿用現有設定」、不覆蓋。真實專案的 `.env` 未重新產生 |
| §1-2 `docker compose up -d --build` | 結束碼 0；api `healthy`；migrate `Exited (0)`；worker、frontend、node-a/b/c 啟動 |
| §1-3 `alembic current` | `0012 (head)` |
| §1-4 `seed-demo` | 三家已存在，顯示 `skip …: exists`（可重複執行） |
| §1-5 `smoke_stack.py` | 結束碼 0：掃描 succeeded；semgrep ok（4）、gitleaks ok（0）、內建依賴 ok（4）、內建秘密 ok（1）；trivy、osv-scanner **unavailable**（未配置離線漏洞庫，符合預期）；聯防一輪由 node-a/b/c 發布、3 家參與 |
| §2 步驟 1–4、6–8 | 以 `frontend/scripts/capture-screenshots.mjs` 登入示範企業 A 並擷取 11 張畫面（登入、總覽簡易模式、發現事項、應變建議、知識庫時間軸、訊息檢查、事件關聯、聯防、手機版 3 張），逐張檢視：繁中標籤、示範資料標記、表格未擠壓。擷取後已還原 repo 內的 README 截圖 |
| §2 步驟 5 改善任務 | 本次未手動走；由前端 E2E `remediation.spec.ts`（同日 18 passed 之一）涵蓋 |
| §2 步驟 9 設定頁 165 狀態 | 2026-11-30 補驗：`frontend/test-output/screenshots/12-settings-intel.png` 畫面與描述一致 |
| §3 擴充功能（真實 Chrome） | **未測**（需人工，BROWSER_EXTENSION §3.2）；Playwright 載入測試版 22 passed（2026-11-30，含封鎖生命週期） |
| §4 `docker compose down -v` 完全重設 | 開發環境**未執行**（會刪除作者的資料）。2026-11-30 改在拋棄式 compose 專案 `csfresh` 驗證：`setup.ps1` → `/setup` → 重置 → 重新初始化，通過（PROGRESS） |
