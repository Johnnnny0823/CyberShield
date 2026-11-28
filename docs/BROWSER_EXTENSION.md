# CyberShield 瀏覽器擴充功能（架構、權限與威脅模型）

> 2026-11-29｜Phase 2 M2。原規格的三份文件（架構、威脅模型、權限）依 PHASE2_REVIEW X10 合併於此。決策：ADR-024、025、028、029。
> 狀態：ScamLens、AI Privacy Shield **已實作並測試**；Web Agent Shield（偵測）、Agent Supply Chain Guardian（送到 Scanner 捷徑）、Extension Guardian（唯讀權限說明）**已實作基本版**，見 §6。**尚未上架 Chrome Web Store**，只能以「載入未封裝項目」安裝。

## 1. 組成與程式位置

| 檔案 | 角色 |
|---|---|
| `extension/build.mjs` | esbuild 打包＋產生 manifest（`dist/` 正式版、`dist-test/` 測試版） |
| `extension/src/background.ts` | Service worker：按需分析目前分頁、儲存結果、回報事件、依授權註冊 Privacy Shield 內容腳本 |
| `extension/src/lib/url.ts` | 網址分析（移植自後端 `message_url.py`） |
| `extension/src/lib/text.ts` | 訊息關鍵字規則（共用 `fixtures/rules/message_rules.json`） |
| `extension/src/lib/page.ts` | ScamLens 頁面規則（PAGE-*：未加密密碼欄、跨網域表單、品牌登入頁、假投票／假購物／假客服） |
| `extension/src/lib/privacy.ts` | AI Privacy Shield 偵測與遮罩（金鑰樣式、Email、身分證字號＋檢查碼、手機、信用卡＋Luhn、企業自訂規則） |
| `extension/src/lib/agent.ts` | Web Agent Shield：間接提示注入與隱藏文字偵測 |
| `extension/src/lib/extguard.ts` | Extension Guardian：權限說明與變更比對 |
| `extension/src/content/privacy.ts` | 在 AI 網站上的內容腳本（只在使用者授權後註冊） |
| `extension/src/popup.ts`、`options.ts` | 彈出視窗與設定頁 |
| `fixtures/rules/*.json` | 與後端共用的規則資料與測試向量 |
| `backend/app/routers/browser.py` | 裝置權杖管理與事件接收 |

## 2. 權限（最小權限，ADR-024）

| 權限 | 類型 | 用途 | 何時取得 |
|---|---|---|---|
| `activeTab` | 必要 | 使用者按下「分析此頁」時，暫時讀取**那一個**分頁 | 安裝時（不顯示網站存取警告） |
| `scripting` | 必要 | 在已授權分頁執行收集函式；註冊 Privacy Shield 內容腳本 | 安裝時 |
| `storage` | 必要 | 設定、本機統計、分頁分析結果 | 安裝時 |
| AI 網站網域（chatgpt.com、claude.ai 等 6 個） | **選用**主機權限 | AI Privacy Shield 讀取輸入框 | 使用者在設定頁啟用模組並同意時 |
| Dashboard API 網域 | **選用**主機權限 | 回報事件 | 使用者填入 API 網址並同意時 |
| `management` | **選用** | Extension Guardian 讀取已安裝擴充功能清單 | 使用者啟用該模組並同意時；關閉時主動移除 |

**刻意不申請**：`<all_urls>` 主機權限、`tabs`、`history`、`cookies`、`webRequest`、`declarativeNetRequest`。代價是 ScamLens 不會自動在每個網頁執行，需要使用者按下分析（PHASE2_REVIEW X3）。

測試版（`dist-test`）另外加上 `http://127.0.0.1/*` 與 `http://*.example/*` 主機權限，並把 AI 網站清單換成本機假頁面，讓 Playwright 不必模擬工具列點擊；正式版測試會檢查這些權限**不存在**。

## 3. 資料流與隱私

```mermaid
flowchart LR
  U[使用者按下分析] --> C[收集函式：URL、標題、可見文字 20k 字、隱藏文字 5k 字、表單結構]
  C --> A[本機分析 url/text/page/agent]
  A --> P[彈出視窗顯示證據]
  P -- 使用者按「回報」且已設定權杖 --> E[事件：module、註冊網域、規則代碼、短提示]
  E --> API[/api/browser/events/]
  I[AI 網站輸入框] --> D[本機偵測 privacy.ts]
  D --> B[頁面橫幅：遮罩／忽略]
  B -- 自動回報開啟時 --> E2[事件：PRIV-* ＋ 類別次數]
  E2 --> API
```

- 網頁內容、網址路徑、使用者輸入的文字**從不離開瀏覽器**；伺服器的事件 schema 禁止多餘欄位、`site` 必須是網域，E2E 測試以實際網路請求驗證輸入的秘密沒有出現在任何請求中。
- 裝置權杖存於 `chrome.storage.local`（未加密）；權杖只有 `browser:report` 權限，外洩的最壞情況是被注入「待確認」事件。

## 4. 威脅模型（擴充功能部分）

| ID | 威脅 | 控制 | 驗證 |
|---|---|---|---|
| B1 | 擴充功能被入侵／惡意更新後讀取所有網頁 | 不申請 `<all_urls>`；AI 網站與 API 為選用權限；無遠端程式碼（MV3 禁止＋CSP `script-src 'self'`） | `manifest requests no host permissions by default` |
| B2 | 使用者輸入的秘密或個資外流 | 偵測與遮罩只在本機；事件只含類別次數 | `AI Privacy Shield ... never sends the typed secret anywhere` |
| B3 | 惡意網頁偽造訊息給擴充功能 | `onMessage` 只接受 `sender.id === chrome.runtime.id`；內容腳本只送計數 | 讀碼 |
| B4 | 惡意網頁干擾橫幅 | 橫幅放在 shadow root 中；遮罩只改寫使用者自己的輸入框 | 讀碼（open shadow root 是為了可測試，頁面腳本理論上可讀取橫幅文字，但其中只有類別次數） |
| B5 | 權杖被竊用以污染 Dashboard | 權杖只能寫入、可撤銷、有期限、速率限制；事件一律待確認；嚴重度由伺服器規則目錄決定 | `backend/tests/integration/test_browser_api.py`（10 項） |
| B6 | 規則在 Python／TypeScript 間漂移 | 共用 JSON 規則＋共用測試向量 | pytest `test_shared_vectors.py`（22）與 Vitest 同一份向量 |
| B7 | 正規表示式阻斷服務（使用者自訂規則） | 規則長度上限 200、最多 50 條；掃描文字上限 20,000 字 | 讀碼；**未做**最壞情況的回溯量測 |

## 5. 已知限制

- ScamLens 只在使用者按下時分析；不保護使用者沒有分析的頁面。
- AI Privacy Shield 依賴各 AI 網站的 DOM；網站改版可能失效（失效時就是沒有提醒，不會擋住網站）。對 contenteditable 輸入框遮罩會失去格式。
- 規則式偵測：語意改寫、圖片中的文字、非中英文內容都可能漏掉。
- 威脅情資仍是本地 fixture。
- 未在真實 Chrome Web Store 審查流程中驗證；權限說明是否完全符合商店政策，上架前需逐項核對官方政策。

## 6. 其他三個模組（M4，基本版）

| 模組 | 已做 | 刻意不做 |
|---|---|---|
| Web Agent Shield | 分析頁面時偵測可見與隱藏文字中的注入語句、隱藏 Unicode | 控制或攔截任何 AI agent（ADR-029） |
| Agent Supply Chain Guardian | 在 GitHub 專案頁提供「開啟 Security Scanner」，Dashboard 顯示下載 ZIP 後上傳的說明 | 由擴充功能或後端下載、執行 repo（ADR-028） |
| Extension Guardian | 經使用者授權後列出擴充功能、說明權限、比對版本與權限變更 | 停用其他擴充功能；宣稱能看到其他擴充功能的實際行為 |

## 7. 安裝與測試

```powershell
cd extension; npm ci; npm run build
```

在 Chrome 開啟 `chrome://extensions`，啟用開發人員模式，「載入未封裝項目」選擇 `extension/dist`。

| 測試 | 指令 | 結果（2026-11-29） |
|---|---|---|
| 型別 | `npx tsc --noEmit` | 通過 |
| 單元＋共用向量 | `npm test` | 33 passed |
| 擴充功能 E2E（真實 Chromium 載入測試版） | `npm run test:e2e` | 6 passed |
