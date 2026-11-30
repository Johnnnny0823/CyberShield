# 工程現代化評估（ROADMAP I1–I4，2026-11-30）

> 範圍：開發體驗、CI 與工具鏈。**沒有新增產品功能、沒有改產品程式碼**（`backend/app`、`frontend/src`、`extension/src` 與 `fixtures/` 與 `main` 相同），沒有改 HOLDOUT_FREEZE、沒有移動或新增 tag。決策見 [ADR-042](DECISIONS.md)（換行問題見 ADR-043）。
> **涵蓋範圍**：目前完成的是 CI 與**部分**安全檢查（ruff `S` 規則、pip-audit、npm audit、研究凍結檢查）。**尚未**具備完整 DevSecOps：沒有 Docker image 建置驗證、沒有 SBOM、沒有 repository 秘密掃描。
> 原則：先量測、再決定；目前做法可用且替代方案沒有可量測的好處時，保留現狀。

## 1. 結論

| 項目 | 決定 | 依據（本文各節） |
|---|---|---|
| GitHub Actions CI（I4） | **採用**（CI＋部分安全檢查，不是完整 DevSecOps） | 第一次真實執行即全部通過，約 2 分鐘（§2） |
| Oxlint 取代 ESLint（I3） | **不採用**，保留 ESLint | 快 70 倍但 ESLint 暖機只要 14.5 秒；React Compiler 規則行為不同；2 條規則不支援（§3.1） |
| Oxfmt（I3） | **不採用** | 會改寫 46 個檔案、約 2,900 行，純格式變動，沒有觀察到格式不一致造成的問題（§3.2） |
| React＋Vite 取代 Next.js（I1） | **不遷移，也不做 PoC** | localhost 量測沒有觀察到迫切的效能瓶頸（§4），但**沒有證明 Next.js 比 Vite 快**；遷移要重做 CSP nonce 與同源 API 代理 |
| 資源量測基準（I2） | **完成** | §4 的數字與可重跑腳本 |

## 2. CI（`.github/workflows/ci.yml`）

三個平行 job，都在 `ubuntu-24.04`，每個 job 使用自己的 PostgreSQL 17 服務容器（與 docker compose 同版本；帳密只是 CI 用的佔位字串，**不使用任何 repository secret**）。

| Job | 步驟（全部是既有檢查，沒有新增測試套件） |
|---|---|
| Backend | `uv sync --frozen` → `ruff check`（含 flake8-bandit `S` 規則）→ `ruff format --check` → 研究凍結檢查 → `docker/db/init.sh` 建角色與資料庫 → 空資料庫 `alembic upgrade head` → `pytest -rs` → `pip-audit` |
| Frontend | `npm ci` → `tsc` → `eslint` → `npm audit`（high 以上）→ `next build`（只建置一次）→ Playwright E2E（獨立 `cybershield_e2e` 資料庫，重用上一步建置） |
| Extension | `npm ci` → `tsc` → Vitest（含 SF-1～SF-6）→ `npm audit` → 正式版＋測試版建置 → 真實 Chromium E2E |

- **權限**：workflow 層級只有 `contents: read`；checkout 設 `persist-credentials: false`。
- **第三方 Action 釘選到完整 commit SHA**（註解標版本）：checkout v7.0.1、setup-node v7.1.0、setup-uv v10.4.0、upload-artifact v7.0.2。SHA 由 GitHub API 從官方 repo 的 tag 取得，皆為輕量 tag 直接指向 commit。
- **避免重複**：沒有 matrix；前端只建置一次（`CS_E2E_PREBUILT=1` 讓 Playwright 跳過自己的 `next build`，預設行為不變）；npm 與 uv 依 lockfile 快取。
- **研究凍結檢查** `backend/scripts/check_research_freeze.py`（唯讀、不連網、不碰資料庫）：規則檔雜湊（換行正規化為 CRLF 後）＝registry 的 `holdout_freeze.rules_version`＝`HOLDOUT_FREEZE.md` 記載值；tag `v0.1.0-alpha` 必須解析到固定 commit `590787d7bc6cab7f0a125a50c95e751c52aa3c05`，凍結內容從該 commit 讀取；兩個 v1 資料集在**換行正規化後內容相同**（不是逐位元組比對工作區檔案）。實測：竄改規則或資料集一個字元、在丟棄式 clone 移動 tag，皆失敗。

**真實執行結果**（run [46400991298](https://github.com/Johnnnny0823/CyberShield/actions/runs/46400991298)，commit `294aace`，2026-11-30）：

| Job | 結果 | 時間 |
|---|---|---|
| Backend | ruff 通過；凍結檢查 OK（`70b2c99eeeb931ef`）；pytest **277 passed、1 skipped**；pip-audit 0 | 1 分 47 秒 |
| Frontend | tsc、eslint 通過；npm audit 0；`next build` 約 8 秒；Playwright **19 passed** | 1 分 53 秒 |
| Extension | Vitest **96 passed**；npm audit 0；Chromium E2E **30 passed** | 47 秒 |

**限制（沒有假裝涵蓋）**
- `test_setup_scripts.py` 的 Windows PowerShell 測試在 Linux runner 上 skip（Windows 本機則是另一項 POSIX sh 測試 skip）；`setup.ps1` 仍只在本機驗證。
- CI **不建置 Docker image、不跑 docker compose 堆疊模式的 E2E**，也不跑 worker 容器內的掃描器（Semgrep、Gitleaks、OSV、Trivy）；這些仍依發布檢查表在本機執行。
- ROADMAP I4 提到的**秘密掃描**目前專案沒有既有的 repo 掃描流程，CI 沒有新增，列為後續；也沒有產生 SBOM。
- `npm audit` 以 high 為門檻，moderate／low 不會讓 CI 失敗（目前三者皆為 0）。
- 兩個 job 共用同一個 uv 快取鍵，後完成的 job 會顯示 "Unable to reserve cache"，只是警告。

### 2.1 發現：凍結的 `rules_version` 依賴 Windows 換行

凍結值 `70b2c99eeeb931ef` 是對 **Windows 工作區（CRLF）** 的位元組計算的；git 內存為 LF（`.gitattributes` `eol=lf`），所以**全新 clone 或 Linux 上**的同一份規則會算出 `794f02bff4035b2d`，`holdout.py` 會拒絕執行。已驗證：把 tag 上的規則檔換成 CRLF 後雜湊恰為 `70b2c99eeeb931ef`，**規則內容沒有變**。

- CI 檢查改用「換行正規化為 CRLF 後」比對，因此在任何作業系統都檢查同一份內容。
- **沒有改** `holdout.py`、`external_registry.json` 或 `HOLDOUT_FREEZE.md`（凍結期間不得變更）。完整紀錄與 `holdout.py` 目前的限制見 **ADR-043**：保留集公布後要在原本的 Windows 工作區（`D:\CyberSC`）執行；若要改變雜湊方式須另立 ADR。

## 3. Oxc 工具鏈評估（同一個 commit、同一台機器）

### 3.1 Oxlint 與 ESLint（前端 `frontend/`，37 個 TS/TSX 檔、4,645 行）

| | ESLint 9（`eslint-config-next` core-web-vitals＋typescript） | Oxlint 1.95.0（設定為相同規則與嚴重度） |
|---|---|---|
| 執行時間（3 次） | 44.3 秒（冷）、14.8 秒、14.5 秒 | 0.30、0.20、0.19 秒 |
| 啟用規則 | 86 | 對應到 80 條（77 條同名＋3 條 typescript-eslint 改用核心規則） |
| 結果 | 0 錯誤、0 警告 | 2 個錯誤 |

- **Oxlint 不支援**：`react/no-deprecated`、`@next/next/no-location-assign-relative-destination`（另有 4 條是無作用的輔助或設定規則：`jsx-uses-react`、`jsx-uses-vars`、`react-hooks/config`、`react-hooks/gating`）。
- **行為不同**：Oxlint 的 `react/purity` 把 `knowledge/page.tsx` 的 `new Date().getFullYear()` 判為錯誤，ESLint 的 React Compiler 實作不判；Oxlint 的 `no-html-link-for-pages` 對 App Router 的 `<a href="/account">` 報錯，ESLint 版只檢查 `pages/` 路由。兩者都不是 ESLint 漏掉的錯誤，而是兩套實作的判準不同。
- 14 條 React Compiler 規則（`refs`、`purity`、`immutability`、`set-state-in-effect` 等）是 ESLint 版本直接使用 React Compiler 分析，Oxlint 是重新實作。
- **決定**：保留 ESLint。省下約 14 秒對約 2 分鐘的 CI 沒有實質影響；混用（Oxlint＋`eslint-plugin-oxlint`）仍要跑最慢的 ESLint React Compiler 規則，省不到時間卻多兩個依賴。TypeScript 型別檢查照舊。
- 擴充功能目前沒有 linter。用 Oxlint 預設規則試跑得到 6 個警告，逐一檢查全部是刻意寫法（隱藏 Unicode 偵測的字元類別、ASCII 判斷的控制字元 regex、以三元運算當敘述）或風格，沒有實際錯誤，因此不新增。

### 3.2 Oxfmt 0.80.0

專案的 TS/TSX 目前沒有格式化工具（後端已用 `ruff format`）。以 `printWidth` 120（貼近現有風格）試跑：前端 31／38 檔、+2,053／−621 行；擴充功能 15／17 檔、+170／−53 行，主要是把長的一行拆成多行。沒有觀察到格式不一致造成的問題，大量純格式變動會干擾 `git blame` 與審查，因此**不採用**、沒有格式化 commit。

## 4. Next.js 基準量測（I2）

量測對象：本機執行中的 Docker 堆疊（`cybershield-frontend:0.1.0`；`frontend/` 自 v0.1.3-alpha 後沒有變更），示範企業 A。頁面載入用 `frontend/scripts/bench_page_load.mjs`：每個路由 5 次、每次全新瀏覽器 context（冷快取），取中位數；Playwright Chromium，同一台機器、localhost。

| 指標 | 數值 |
|---|---|
| 建置時間 | CI `next build` 約 8 秒（編譯 3.0 秒，21 個路由） |
| Docker image | 86 MB（壓縮內容）；`docker images` 顯示 337 MB（本機解壓後） |
| 前端容器 RAM（閒置） | 87 MiB（同時間 API 容器 112 MiB） |
| 首次載入 JS | 7 個檔、約 141–144 KB（壓縮傳輸） |
| 全部 JS chunk | 29 個、242.8 KB gzip；最大的 70 KB gzip 含 React DOM（換成 Vite 仍需要），Next.js 執行環境估計約 45–80 KB gzip（以內容特徵判斷，近似值） |

| 路由 | TTFB | DOMContentLoaded | load |
|---|---|---|---|
| `/login` | 25 ms | 54 ms | 125 ms |
| `/` | 18 ms | 52 ms | 115 ms |
| `/findings` | 11 ms | 41 ms | 94 ms |
| `/knowledge` | 13 ms | 37 ms | 94 ms |
| `/scans` | 10 ms | 38 ms | 103 ms |
| `/audit-log` | 15 ms | 45 ms | 118 ms |

六個路由的回應都帶 nonce CSP。第二次重跑數字相近（例如 `/` load 97 ms）。這是 localhost 量測，不代表慢速網路下的表現。

**Next.js 實際用到的部分**：`next/link`（12 個檔）、`next/navigation`（3）、`proxy.ts`（每次請求產生 CSP nonce）、`next.config.ts` 的同源 `/api` rewrite 與安全標頭。

## 5. 框架建議（I1）

**保留 Next.js，不做 Vite PoC。**

- 目前**沒有觀察到迫切的效能瓶頸**：localhost 上載入約 0.1 秒、建置 8 秒、RAM 87 MiB。這**不代表已證明 Next.js 比 Vite 快**——沒有做 Vite 量測，慢速網路、低階設備與負載下也都沒有量。Vite 可能省下 Next.js 執行環境的數十 KB 與部分 RAM，但在目前量測範圍內看不到需要它解決的問題。
- 遷移成本落在安全面：同源 API 代理要改由另一個伺服器（如 nginx）提供；CSP 要改成靜態政策並重新驗證；`proxy.ts`、21 個畫面的路由、E2E 都要調整。這些都可以做到而不加入 `unsafe-inline`／`unsafe-eval`，但需要重新做安全驗收，換來的效益無法量測。
- 依 PoC 規則，不拿精簡 Vite 示範與完整 Next.js 比較；因此沒有 Vite 數字，也不宣稱任何改善。
- 若未來出現具體問題（例如必須部署成純靜態檔、或低記憶體設備），再以本文 §4 為基準做有範圍的 PoC 並另立 ADR。

## 6. 重現方式

```powershell
cd backend; uv run python scripts/check_research_freeze.py
cd frontend; $env:CS_DEMO_PASSWORD='<.env 的值>'; node scripts/bench_page_load.mjs http://127.0.0.1:3000 owner@demo-a.test D:\AI-Workspace\benchmarks\CyberShield\page-load.json
```

原始量測檔（lint 計時、ESLint／Oxlint 規則對照、Oxfmt 差異範例、頁面載入 JSON、CI log）存放在 repo 外的 `D:\AI-Workspace\benchmarks\CyberShield\` 與 `D:\AI-Workspace\logs\CyberShield\`，沒有 commit。
