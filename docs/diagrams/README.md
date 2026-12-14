# 架構圖索引（Architecture Diagrams）

> 2026-11-30 建立（依據 `main@0f5b741`）；2026-12-14 於分支 `refactor/vite-frontend` 更新：01／02 改為 Vite＋nginx 前端並重建（03–06 重建後逐位元組不變），新增 07–13 七張 draw.io 正式圖。
> 既有的 Mermaid 圖（`docs/ARCHITECTURE.md`、`docs/BROWSER_EXTENSION.md`、README）**保留不動**；本目錄是給申請文件與簡報用的正式版。

## 圖表清單

| # | 圖 | 狀態 | 對應程式位置 | 依據文件／ADR |
|---|---|---|---|---|
| 01 | [系統架構](svg/01-system-architecture.svg)（[PNG](png/01-system-architecture.png)） | 已實作；聯防節點為實驗性 | `docker-compose.yml`、`frontend/nginx.conf`、`frontend/security-headers.mjs`、`backend/app/main.py`、`backend/app/{risk,correlation,remediation,intel_feeds,incidents,kb_refresh,worker,db}.py`、`backend/app/federation/`、`extension/src/background.ts` | ARCHITECTURE §2、§9；ADR-003、004、017、020、021、024、025、038 |
| 02 | [安全架構](svg/02-security-architecture.svg)（[PNG](png/02-security-architecture.png)） | 已實作；TLS 反向代理為規劃中；Secrets 為部分實作 | `backend/app/{security,mfa,deps,audit,db,config}.py`、`backend/app/routers/{auth,browser}.py`、`backend/migrations/versions/0002_rls_and_privileges.py`、`frontend/nginx.conf`、`frontend/security-headers.mjs`、`docker-compose.yml` | ADR-003、004、007、017、019、025、033；SELF_SECURITY_AUDIT；THREAT_MODEL |
| 03 | [瀏覽器擴充功能架構](svg/03-browser-extension-architecture.svg)（[PNG](png/03-browser-extension-architecture.png)） | 已實作（含 SF-1～SF-6） | `extension/src/{background,popup,options,settings}.ts`、`extension/src/content/privacy.ts`、`extension/src/lib/{intel,apibase,url,text,page,agent}.ts`、`extension/build.mjs`、`backend/app/routers/browser.py` | ADR-024、025、040；BROWSER_EXTENSION；SECURITY_FINDINGS |
| 04 | [隱私保護協同防禦](svg/04-privacy-preserving-collaborative-defense.svg)（[PNG](png/04-privacy-preserving-collaborative-defense.png)） | **實驗性・單機模擬** | `backend/app/federation/{sharing,coordinator,node}.py`、`backend/app/routers/federation.py`、`backend/app/risk.py`、`docker-compose.yml`（node-a/b/c） | ADR-012、013、021；THREAT_MODEL T17–T20 |
| 05 | [資安風險管理生命週期](svg/05-security-risk-management-lifecycle.svg)（[PNG](png/05-security-risk-management-lifecycle.png)） | 已實作 | `backend/app/{findings_service,risk,correlation,remediation}.py`、`backend/app/routers/{findings,tasks}.py` | ADR-005、011、018、037、041 |
| 06 | [威脅情資管線](svg/06-threat-intelligence-pipeline.svg)（[PNG](png/06-threat-intelligence-pipeline.png)） | 已實作；情資數位簽章為規劃中 | `backend/app/{intel_feeds,cli}.py`、`backend/migrations/versions/0011_intel_feeds.py`、`backend/app/routers/browser.py`（`intel_bundle`）、`extension/src/lib/intel.ts`、`extension/src/background.ts`（`syncIntel`）、`backend/app/analyzers/message_url.py` | ADR-038、039、040；BROWSER_EXTENSION §3；EVALUATION_PROTOCOL §4 |

每個元件的程式位置也寫在 Archify JSON 的 `explanation` 欄位。

## draw.io 正式圖（07–13，GOAL V2.1）

給非程式背景讀者的七張圖。每個方塊都標示狀態：**已實作**（實線）、**實驗性**（橘色虛線）、**開發中（分支，未合併）**（藍色虛線）、**規劃中**（灰色點線）。規劃中的項目不畫成實線，也不代表已有的能力。在 draw.io 中把滑鼠停在方塊上，會顯示對應的程式位置。

| # | 圖 | 可編輯原始檔 | 重點 |
|---|---|---|---|
| 07 | [系統架構](svg/07-system-architecture.svg)（[PNG](png/07-system-architecture.png)） | [drawio](drawio/07-system-architecture.drawio) | 使用者裝置、單機 Docker Compose、外部服務；Exposure Advisor 與 CyberVerity 的實際狀態 |
| 08 | [資料流程](svg/08-data-flow.svg)（[PNG](png/08-data-flow.png)） | [drawio](drawio/08-data-flow.drawio) | 輸入 → 驗證與遮蔽 → 規則分析 → 發現事項 → 改善任務 → 改善驗證；AI 只產生說明 |
| 09 | [安全架構與信任邊界](svg/09-security-trust-boundaries.svg)（[PNG](png/09-security-trust-boundaries.png)） | [drawio](drawio/09-security-trust-boundaries.drawio) | 四個信任邊界與每條跨邊界連線上的實際控制 |
| 10 | [部署架構](svg/10-deployment.svg)（[PNG](png/10-deployment.png)） | [drawio](drawio/10-deployment.drawio) | Compose 網路、容器強化、CI 只驗證不部署 |
| 11 | [AI 與證據管線](svg/11-ai-evidence-pipeline.svg)（[PNG](png/11-ai-evidence-pipeline.png)） | [drawio](drawio/11-ai-evidence-pipeline.drawio) | 已實作的說明層（ADR-010）與規劃中的 CyberVerity 分開畫 |
| 12 | [資料集與評估管線](svg/12-dataset-evaluation.svg)（[PNG](png/12-dataset-evaluation.png)） | [drawio](drawio/12-dataset-evaluation.drawio) | 時間切分、保留集只用一次、凍結檢查；候選資料集未下載 |
| 13 | [產品路線圖](svg/13-product-roadmap.svg)（[PNG](png/13-product-roadmap.png)） | [drawio](drawio/13-product-roadmap.drawio) | Phase 0–6 現況、阻礙與不做的事 |

重建（需要 draw.io desktop；本次使用官方 GitHub release v32.8.0 Windows zip，已核對 SHA-256 與簽章）：

```powershell
python docs/diagrams/drawio/build_drawio.py "<path-to>\draw.io.exe"
```

`build_drawio.py` 是圖的事實來源：元件、狀態與程式位置都寫在裡面；只產生 `.drawio` 不給 draw.io 路徑時不匯出。直接在 draw.io 編輯 `.drawio` 也可以，但下次執行腳本會覆寫，請把修改同步回腳本。PNG 為 2 倍解析度；字形取自主機字型（Windows：Microsoft JhengHei）。

## 狀態標示

| 標示 | 意思 |
|---|---|
| 已實作 Implemented | v0.1.2-alpha 有程式與測試 |
| 實驗性 Experimental | 研究原型；單機多容器模擬，不是真實跨組織部署 |
| 規劃中 Planned | 尚未實作，列在 ROADMAP |

元件的狀態寫在元件底部的標籤；每張圖右上角另有整體狀態。圖底部的「線條」列說明實線、紅色虛線（跨信任邊界或受安全控制）、紫色虛線（非同步、管理者手動、使用者選用或規劃中）。

## 檔案與格式

| 路徑 | 內容 |
|---|---|
| `src/NN-*.architecture.json`、`src/05-*.lifecycle.json` | Archify 原始檔（可編輯；節點、邊、信任邊界、程式位置） |
| `src/NN-*.notes.json` | 標題、整體狀態、說明欄、來源列；`"layout": "wide"` 讓圖佔滿全寬、說明欄移到圖下（05 使用） |
| `svg/NN-*.svg` | 正式向量圖：1920×1080（16:9），內嵌 Archify 匯出的圖，字型改為繁中無襯線字型 |
| `png/NN-*.png` | 3840×2160（2 倍）。16:9 簡報直接使用；A4 橫向印 29 cm 寬約 330 dpi；A4 直向請縮到版心寬度 |
| `tools/build.sh` | 一鍵重建（Archify → 合成 → PNG） |
| `tools/archify-in-container.sh` | 在 Linux 容器內執行 Archify validate／render／export-svg |
| `tools/compose.mjs` | 合成白皮書版面（標題、狀態圖例、說明欄、線條圖例、來源） |
| `tools/render-png.mjs` | 以 Playwright Chromium 把 SVG 轉 PNG |
| `tools/check-collisions.py` | 幾何檢查：連線是否貼近框線標籤、連線標籤是否壓到其他連線、框線或元件（只讀 Archify SVG，不改檔） |

## 如何重建（實際使用的方法）

```powershell
sh docs/diagrams/tools/build.sh
```

需要：

- Archify skill（`tt-a1i/archify` v3.3.2，commit `fe63737`，Apache-2.0）位於 `~/.claude/skills/archify`，或以 `ARCHIFY_DIR` 指定；
- Docker 與任一含 Node ≥ 18 的本機映像（預設 `cybershield-frontend:0.1.0`，本 repo 自己建置）；
- `frontend/node_modules` 已安裝 Playwright（E2E 用的那份）。

**轉換紀錄（沒有偽造格式）**

1. **為什麼在容器內跑 Archify**：Archify 寫檔時會對「仍開著的檔案」建立 hard link 再驗證，Windows 不允許，因此在 Windows 上連 `archify demo` 都失敗（`output/target-changed`、`EISDIR`）。改在 Linux 容器內執行；容器以 `--network none` 啟動，且設定 `ARCHIFY_UPDATE_CHECK_DISABLED=1`，不會連網。
2. **原始碼錨點未啟用**：Archify 可用 `meta.repository`＋`sources` 讓 git 驗證每個節點的程式位置，但容器映像沒有 git。改把程式位置寫進節點 `explanation` 與上表，由人工核對（見下方「來源核對」）。
3. **SVG**：`archify export-svg --theme light`（Archify 自己的匯出，不經瀏覽器）；預設樣式 `blueprint`。`compose.mjs` 再做三件事：背景改白、移除裝飾格線、把字型由等寬（後援為簡體字型 Microsoft YaHei）改成繁中無襯線字型。
4. **PNG**：Playwright Chromium 以 deviceScaleFactor 2 截圖，字形來自主機字型（Windows：Microsoft JhengHei）。在沒有繁中字型的機器上重建，PNG 字形會不同。
5. **合成時的兩項調整**：狀態標籤（已實作／實驗性／規劃中）由 Archify 的 7px 放大為 9px 粗體；05 使用 `wide` 版面（圖寬 1840px、縮放 1.35 倍，原本 1.03 倍）。
6. **未提供**：Archify 的互動式 HTML（每張約 1 MB）不納入版控，`build.sh` 會產生在 `OUT_DIR`。

## 版面檢查（2026-11-30 第二輪）

```powershell
python -I docs/diagrams/tools/check-collisions.py ../cs-scratch/archify-out 12
```

第一輪找到 6 處，修正後為 0：01 HTTP 連線貼近「Docker Compose」框線標籤（改由左側進入 Next.js）；02「HTTPS（規劃）」與「SECURITY DEFINER 取件」標籤跨在框線上、後者壓到元件（標籤改短並指定位置）；03「updateDynamicRules」跨兩個信任邊界（改為「更新 DNR 規則」）；06「CSV（HTTPS）」跨框線（指定位置）。檢查只涵蓋架構圖；05 生命週期圖以目視確認。

**各用途的最小字級**（圖內最小文字＝連線標籤；狀態標籤已放大為 9px）：

| 圖 | 縮放 | 最小字（畫布 px） | 16:9 簡報（13.3 吋寬） | A4 橫向滿版 | A4 直向版心 17 cm | README（約 890px 寬） |
|---|---|---|---|---|---|---|
| 01 | 1.10 | 8.8 | 4.4 pt | 3.6 pt | 2.2 pt | 4.1 px |
| 02 | 1.10 | 8.8 | 4.4 pt | 3.6 pt | 2.2 pt | 4.1 px |
| 03 | 1.21 | 9.7 | 4.8 pt | 4.0 pt | 2.4 pt | 4.5 px |
| 04 | 1.18 | 9.5 | 4.8 pt | 3.9 pt | 2.4 pt | 4.4 px |
| 05 | 1.35 | 10.8 | 5.4 pt | 4.4 pt | 2.7 pt | 5.0 px |
| 06 | 0.89 | 7.1 | 3.6 pt | 2.9 pt | 1.8 pt | 3.3 px |

元件標題為 14px×縮放（約 12–19px），在三種用途都清楚；問題在連線標籤與狀態標籤。建議：

- **README**：內嵌圖只用來看整體結構，細節點進 SVG（向量，可放大）。
- **16:9 簡報**：一張投影片放一張圖；講到細節時放大局部。
- **A4 備審資料**：一頁只放一張圖、橫向滿版；直向版心下連線標籤小於 3 pt，不建議。06 是直長圖，縮放最小，印刷時建議裁出 A 區或 B 區分別放。

## 來源核對（2026-11-30）

逐圖對照程式與文件確認的重點：

- **01**：服務、網路、連接埠依 `docker-compose.yml`（只綁 127.0.0.1；worker 只接 `scan` internal 網路；node-a/b/c 在 `federation` 網路）。
- **02**：CSP nonce 依 `frontend/nginx.conf`、`frontend/security-headers.mjs`；RLS 以 `set_config('app.tenant_id', …)` 依 `backend/app/db.py`；節點 bearer token 依 `federation/coordinator.py`、`node.py`。TLS 在 compose 中不存在，所以標為規劃中。
- **03**：`TRUSTED_CONTEXTS` 依 `background.ts` 的 `setAccessLevel`；權限清單依 BROWSER_EXTENSION §2（ADR-040 修訂後，`declarativeNetRequest` 為必要權限但封鎖預設關閉）。
- **04**：q = 2^61 − 1、`check_params` 依 `sharing.py`；UI 回合只限合成／示範租戶依 `routers/federation.py`。
- **05**：狀態值 `todo`／`in_progress`／`fix_submitted`／`verified`／`verification_failed`／`risk_accepted`／`false_positive` 依 `remediation.py` 與 `routers/tasks.py`；回歸與到期依 `on_regression`、`expire_risk_acceptances`。
- **06**：正規化依 `_clean_domain`；ETag／304 與 sha256 依 `routers/browser.py`；`max_age_days: 45` 依 `intel_feeds.py`。**SHA-256 只是雜湊，不是數位簽章。**

## 已知限制

- 圖是人工依程式繪製的抽象，不是自動從程式產生；Archify 的原始碼錨點驗證沒有執行（見上）。
- 05 的生命週期合併了「已提交修補」到「改善任務」節點，以符合 Archify 的寬度限制；完整狀態寫在說明欄。
- 連線標籤在 A4 直向與 README 內嵌圖中小於一般印刷可讀下限（見上表）；06 最小。
- 版面檢查是依 SVG 幾何的近似判斷（取樣點距離），不保證涵蓋所有視覺上的擁擠。
- 聯防（04）的「模擬企業」是合成租戶，所有節點在同一主機；這張圖不代表任何真實跨企業部署。
