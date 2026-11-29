# CyberShield 瀏覽器擴充功能（架構、權限與威脅模型）

> 2026-11-29｜Phase 2 M2。原規格的三份文件（架構、威脅模型、權限）依 PHASE2_REVIEW X10 合併於此。決策：ADR-024、025、028、029。
> 狀態：ScamLens、AI Privacy Shield、165 涉詐網域情資同步與選用封鎖（ADR-040）**已實作並測試**；Web Agent Shield（偵測）、Agent Supply Chain Guardian（送到 Scanner 捷徑）、Extension Guardian（唯讀權限說明）**已實作基本版**，見 §6。**尚未上架 Chrome Web Store**，只能以「載入未封裝項目」安裝。

## 1. 組成與程式位置

| 檔案 | 角色 |
|---|---|
| `extension/build.mjs` | esbuild 打包＋產生 manifest（`dist/` 正式版、`dist-test/` 測試版） |
| `extension/src/background.ts` | Service worker：按需分析目前分頁、儲存結果、回報事件、依授權註冊 Privacy Shield 內容腳本、同步 165 情資（`syncIntel`）並依設定建立封鎖規則 |
| `extension/src/lib/intel.ts` | 165 情資：完整性檢查（數量＋sha256）、DNR 封鎖規則打包、過期判斷、本機網域比對、狀態文字 |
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
| （無）Dashboard API | 不需要任何主機權限 | 回報事件改由後端只對 `/api/browser/events` 開放 CORS（`CS_EXTENSION_ORIGINS`），不帶 cookie、以裝置權杖驗證 | — |
| `alarms` | 必要 | 每 12 小時同步 165 涉詐網域清單（ADR-040） | 安裝時（不顯示警告） |
| `declarativeNetRequest` | 必要（Chrome 不允許它當選用權限，ADR-040 修訂） | 封鎖 165 清單上的網站（瀏覽器內比對） | 安裝時（**Chrome 會顯示權限警告**）。持有權限不等於啟用：預設沒有任何封鎖規則，使用者在設定頁勾選並同意後才建立 |
| `management` | **選用** | Extension Guardian 讀取已安裝擴充功能清單 | 使用者啟用該模組並同意時；關閉時主動移除 |

**刻意不申請**：`<all_urls>` 主機權限、`tabs`、`history`、`cookies`、`webRequest`、`declarativeNetRequestFeedback`（因此擴充功能看不到哪些請求被擋）、`declarativeNetRequestWithHostAccess`。擴充功能有兩種性質不同的保護，不要混為一談：

| | (a) 頁面 DOM 分析（ScamLens） | (b) 已知涉詐網域封鎖（ADR-040） |
|---|---|---|
| 何時執行 | **只在使用者按下「分析此頁」時**，讀取那一個分頁 | 使用者在設定頁勾選「自動封鎖清單上的網站」並在確認對話框同意後，**每次開啟網頁都會自動比對**（預設關閉） |
| 看什麼 | 網址、標題、可見／隱藏文字、表單結構 | 只有要前往的網域，與本機的 165 清單比對 |
| 誰在比對 | 擴充功能自己的程式碼 | Chrome 的 declarativeNetRequest 引擎；擴充功能**看不到**哪些網站被擋或造訪過 |
| 權限 | `activeTab`（必要） | `declarativeNetRequest`（必要權限，但功能預設關閉） |
| 能擋下新的詐騙網站嗎 | 可能（規則式，召回低） | 不能，只擋已列入清單的網域 |

代價：(a) 不會自動在每個網頁執行，沒按分析的頁面就沒有內容檢查（PHASE2_REVIEW X3）；(b) 是自動的，但只涵蓋已被警方停止解析的網域。

測試版（`dist-test`）另外加上 `http://127.0.0.1/*` 與 `http://*.example/*` 主機權限，並把 AI 網站清單換成本機假頁面，讓 Playwright 不必模擬工具列點擊；正式版測試會檢查這些權限**不存在**。除了這兩個主機權限，**測試版與正式版的 API 權限必須完全相同**（E2E `test build declares exactly the production permissions`）：2026-11-30 曾因測試版多給 `declarativeNetRequest`，掩蓋了正式版無法啟用封鎖的問題。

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

**信任邊界（v0.1.2-alpha，SECURITY_FINDINGS SF-1～SF-6）**

- **Storage 存取**：`storage.local` 設為 `TRUSTED_CONTEXTS`，只有擴充功能頁與 service worker 能讀寫。內容腳本讀不到權杖與 API 網址，只能透過 `privacy-config` 拿到 `{enabled, customRules}`。
- **訊息授權**：以 `sender.url` 是否為擴充功能頁來判斷。內容腳本只能送 `privacy-config` 和 `privacy-event`。
  - `privacy-event` 必須符合固定格式：`PRIV-*` 規則加上整數次數。
  - `site` 由 sender 推導，訊息本身不帶。
  - 每個分頁每 10 分鐘最多 10 筆。
  - Privacy Shield 停用時一律拒絕。
- **警示框**：點擊與輸入都要求 `isTrusted`。Shadow root 是 open 的，**不是**隔離邊界。
- **API 網址**：必須是 https；http 只允許 loopback。所有帶憑證的請求都用 `redirect:"error"`，並在送出前重新檢查網址。

### 165 涉詐網域情資（ADR-040）

| 層次 | 做法 | 需要的權限 | 送出的資料 |
|---|---|---|---|
| 已知涉詐網域 | 下載整份清單存在本機（sha256＋數量驗證、ETag）。預設在使用者按下分析時比對；勾選「自動封鎖清單上的網站」後由瀏覽器以 DNR 規則擋下 | 比對不需新權限；封鎖使用必要權限 `declarativeNetRequest`，但要使用者在設定頁明確啟用 | 下載請求只帶裝置權杖與 ETag，**不帶任何網址** |
| 網址啟發式 | 既有規則（仿冒、可疑 TLD 等） | 無 | 無 |
| 頁面 DOM 分析 | 使用者按下分析才讀取該分頁 | `activeTab` | 只在使用者按「回報」時送出規則代碼 |

- 9.7 萬個網域以每條規則 1,000 個打包，約 97 條動態規則（上限 30,000）；本機實測建立 0.44 秒、儲存 1.98 MB（單次量測）。
- 清單超過 `max_age_days`（45 天）時 popup 顯示「已過期」；非 ASCII 網域會跳過並計數。
- **沒有數位簽章**：伺服器被入侵時可發送假清單（最壞情況是誤擋網站，使用者可關閉封鎖）。
- 真實 Chrome 安裝時的權限警告**未手動測試**（見 §3.2 手動驗收步驟）。

#### 各情境的行為與測試證據（2026-11-30 更新）

| 情境 | 行為 | 證據 |
|---|---|---|
| 首次同步 | 下載清單、檢查數量與 sha256、存入 `chrome.storage.local`，依設定建立封鎖規則 | E2E `165 intel: local match on demand…`；規模 E2E 96,709 個網域 → 97 條規則 |
| 再次同步（未變更） | 帶 `If-None-Match`，伺服器回 304，不重新下載，只更新「同步時間」 | 同上（第二次同步訊息「最新」） |
| 只送出什麼 | 下載請求只帶裝置權杖與 ETag，不帶任何造訪過的網址 | 同上（檢查 mock 伺服器收到的所有請求路徑） |
| 預設（不封鎖）時比對 | 使用者按「分析此頁」時比對本機清單，命中顯示 `INTEL-TW165-DOMAIN`（high） | 同上 |
| 選用封鎖 | 清單上的網域與其子網域在 main_frame／sub_frame 被擋（`ERR_BLOCKED_BY_CLIENT`），其他網站正常 | 同上；規模 E2E |
| 關閉封鎖 | 移除所有本擴充功能建立的動態規則 | 同上 |
| 過期（超過 `max_age_days` 45 天） | popup 顯示「已過期，可能漏掉新的詐騙網站」；**封鎖不會因過期而停用**（舊清單上的網域仍是已知詐騙網域） | Vitest `states staleness…`、`stale list keeps blocking but says so…` |
| 更新失敗：網路錯誤 | 回報「無法連線伺服器」，**保留上一份已驗證的清單與規則** | E2E `165 intel update failures keep the previous verified copy…`（本次新增） |
| 更新失敗：權杖撤銷（401） | 回報「裝置權杖無效或已撤銷，請重新綁定」，保留上一份 | 同上 |
| 更新失敗：伺服器未匯入（404） | 回報「伺服器尚未匯入 165 情資」，保留上一份 | 同上 |
| 更新失敗：雜湊不符／數量不符 | 拒絕整份下載，不匯入被竄改或截斷的清單，保留上一份 | 同上；Vitest `verifies integrity and rejects truncation or tampering` |
| 首次安裝 | 權限已在安裝時取得，但設定預設關閉、**沒有任何封鎖規則**；同步清單後仍不封鎖，popup 顯示「只在你按『分析此頁』時比對」 | E2E `lifecycle.spec.ts`：`first install…` |
| 啟用（設定頁勾選＋確認對話框按確定） | 建立規則、清單網域被擋、設定頁顯示「自動封鎖已啟用（N 條規則）」，popup 一致 | `enable in options…` |
| 在確認對話框按取消 | 設定維持關閉、沒有規則 | `declining the consent dialog…` |
| 關閉 | 移除所有 id ≥ 100000 的規則（不只改設定值）；不需要對話框；popup 一致 | `disable in options removes every rule…` |
| 12 小時自動同步（以真正的 `onAlarm` 觸發，提早到 0.5 秒） | 重新下載清單，但以「目前設定」對齊規則；使用者關掉的封鎖**不會被重新打開**；Service Worker 重啟時不重設 alarm 的下次時間 | `12-hour auto-sync … never re-enables blocking…` |
| 規則建立失敗（模擬 `updateDynamicRules` 失敗） | 設定頁顯示「封鎖規則更新失敗（原因）」與「已儲存，但封鎖規則建立失敗」；popup 警告「目前沒有生效的封鎖規則」，**不宣稱已啟用**；下次儲存可恢復 | `rule-creation failure is reported…` |
| 下載中斷（伺服器送一半就斷線） | 回報錯誤，保留上一份已驗證清單與規則 | `interrupted intel update…` |
| 過期 | popup 同時顯示「已過期」與「已啟用自動封鎖」；仍封鎖；重新同步後提示消失 | `stale list keeps blocking…` |
| 瀏覽器重啟（同一個設定檔） | 設定、規則、alarm 都保留，仍封鎖；關閉狀態下重啟後也不會出現規則 | `browser restart…`、`disabled before a restart stays disabled…` |
| 擴充功能更新（模擬：磁碟上版本改為 0.1.1 後重啟瀏覽器） | 啟用狀態保留，`onInstalled`／`onStartup` 依設定重新對齊規則 | `extension update…`。**真正從商店更新未測** |
| popup／設定頁／儲存的設定／實際規則一致 | popup 讀 `getDynamicRules()` 的實際數量；設定開但沒規則 → 警告；設定關但有殘留規則 → 警告 | 上述 E2E＋Vitest `status text matches the rules actually installed…` |
| 真實 Chrome 安裝時的權限警告文字 | **未測**（需人工，見 §3.2） | — |

### 3.2 真實 Chrome 手動驗收（E2E 不能取代）

E2E 用的是測試版與 Playwright 內建 Chromium；以下只能由人在自己的 Chrome 上做。**完整逐步指引與紀錄表見 [`CHROME_MANUAL_ACCEPTANCE.md`](CHROME_MANUAL_ACCEPTANCE.md)**（含不開啟任何網站的 `testMatchOutcome` 封鎖驗證），以下為摘要。全程只用合成網域，**不要造訪真實詐騙網站**。

1. 建置正式版：`cd extension`、`npm ci`、`npm run build`，產生 `extension/dist/`。
2. Chrome 開 `chrome://extensions` → 右上「開發人員模式」→「載入未封裝項目」→ 選 `extension/dist`。記下是否出現權限說明；在擴充功能「詳細資料」頁確認權限列有「封鎖任何網頁上的內容」一類的文字（實際字樣依 Chrome 版本），且**沒有**「讀取及變更所有網站資料」。
3. 不改任何設定，開 popup：165 區塊應顯示「尚未同步」，不應出現「已啟用自動封鎖」。
4. 在 Dashboard「設定 → 瀏覽器裝置權杖」產生綁定碼，於擴充功能設定頁填 API 網址與綁定碼連線，按「立即同步情資」。（伺服器需已匯入 165 清單，否則會顯示「伺服器尚未匯入」。）
5. 勾選「自動封鎖清單上的網站」→ 按「儲存」→ 對話框先按**取消**：重新開設定頁，勾選框應為未勾選。
6. 再勾選 → 儲存 → 按**確定**：設定頁下方應顯示「自動封鎖已啟用（N 條規則）」。
7. 驗證封鎖不需造訪詐騙網站：在 `chrome://extensions` 打開本擴充功能的 Service Worker 主控台，執行 `chrome.declarativeNetRequest.getDynamicRules().then(r => r.length)`，應等於步驟 6 的 N。
8. 取消勾選 → 儲存：應顯示「自動封鎖已關閉，沒有任何封鎖規則」；主控台再查一次應為 0。
9. 重新啟用後**完全關閉 Chrome 再開**：popup 仍顯示已啟用，主控台規則數不變。
10. 關閉封鎖後再重啟 Chrome：規則數仍為 0。
11. 把結果（Chrome 版本、權限警告實際文字、各步驟是否符合）記在 RELEASE_CHECKLIST。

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

- ScamLens 的**頁面內容（DOM）分析**只在使用者按下時執行；不檢查使用者沒有分析的頁面內容。自動的內容分析（「主動模式」）已評估（PRODUCT_USABILITY_REVIEW §3）：逐站授權涵蓋不到新的釣魚網域，全站權限又違反最小權限，因此不實作。
- 自動保護只有一種：使用者在設定頁明確啟用後，以 declarativeNetRequest 封鎖 **165 清單上已知的**涉詐網域（ADR-040，§3）；不在清單上的網站不會被自動檢查。
- AI Privacy Shield 在彈出視窗顯示目前網站是否受保護（含「找不到輸入框，可能改版」），並列出保護不到的管道：上傳檔案、截圖／拖放、桌面或手機 App、其他瀏覽器、API／外掛、不支援的 AI 網站。
- AI Privacy Shield 依賴各 AI 網站的 DOM；網站改版可能失效（失效時就是沒有提醒，不會擋住網站）。對 contenteditable 輸入框遮罩會失去格式。
- 規則式偵測：語意改寫、圖片中的文字、非中英文內容都可能漏掉。
- 165 情資只涵蓋已被警方停止解析的網域；新出現的詐騙網域在列入前仍會漏掉。網址啟發式對真實詐騙網域的召回只有 0.10%（EVALUATION_PROTOCOL）。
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

| 測試 | 指令 | 結果 |
|---|---|---|
| 型別 | `npx tsc --noEmit` | 通過 |
| 單元＋共用向量 | `npm test` | 77 passed（2026-11-30） |
| 擴充功能 E2E（真實 Chromium 載入正式版 manifest 檢查＋測試版） | `npm run test:e2e`（會同時建置 `dist` 與 `dist-test`） | 22 passed（2026-11-30：含封鎖生命週期 11 項） |

`npm test` 的延遲測試只寫到 `extension/test-output/`（已加入 .gitignore），不再改寫研究結果。要正式更新 H8 數字時才執行 `npm run exp:h8`，它會寫入 `docs/results/h8_extension_latency.json`。


## 8. Chrome Web Store 政策核對（2026-11-29）

依官方文件逐項核對（只讀政策頁，未實際送審）：

| 政策要求（來源） | 本擴充功能 | 狀態 |
|---|---|---|
| 只要求提供功能所需的最窄權限，**選用權限同樣適用**（[User Data FAQ › Minimum Permission](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq)） | 必要權限 5 個（`activeTab`、`scripting`、`storage`、`alarms`，依 [permissions list](https://developer.chrome.com/docs/extensions/reference/permissions-list) 皆無安裝警告；以及 `declarativeNetRequest`，**有安裝警告**，因 Chrome 不允許它當選用權限而列為必要，功能預設關閉，ADR-040 修訂）；選用主機權限只列 6 個 AI 網站；`management` 為選用（警告文字「Manage your apps, extensions, and themes.」）。`declarativeNetRequest` 的實際警告文字未在真實 Chrome 確認。**本次核對後移除了原本的選用 `http://*/*`、`https://*/*`**，改由後端 CORS 讓回報不需主機權限 | ✅ 已修正並以 E2E 斷言 |
| 只能收集、使用或傳輸「揭露的單一用途所必需」的使用者資料；瀏覽活動的收集除使用者功能所需外禁止（[Limited Use](https://developer.chrome.com/docs/webstore/program-policies/limited-use)） | 分析在本機；回報只含網域、規則代碼、次數，且需使用者設定權杖並按下回報或開啟自動回報 | ✅ 設計符合；送審時需填寫資料用途表 |
| 即使只在本機處理，也必須揭露如何處理使用者資料；處理使用者資料者須提供隱私權政策（User Data FAQ 第 3、6、14 項） | `docs/PRIVACY_POLICY.md`；設定頁有隱私說明 | ⚠️ 上架前需把隱私權政策放在公開網址並填入開發者後台 |
| 醒目揭露與同意必須在產品介面內、在使用者同意前呈現，不能只寫在隱私權政策（User Data FAQ 第 10 項；[Disclosure requirements](https://developer.chrome.com/docs/webstore/program-policies/disclosure-requirements)） | **本次新增**：啟用 AI Privacy Shield 時先跳出說明「會讀取輸入框文字、只在本機分析、不傳送」並要求同意，之後才申請網站權限 | ✅ 已實作（`options.ts`） |
| 在自己控制的網站上聲明符合 Limited Use（Limited Use 第 6 項） | `PRIVACY_POLICY.md` 已加入聲明 | ⚠️ 上架時需放到公開網站 |
| 擴充功能的完整功能必須能從送審程式碼看出；不可執行遠端取得的字串（[MV3 requirements](https://developer.chrome.com/docs/webstore/program-policies/mv3-requirements)） | 所有邏輯與規則都在套件內；伺服器只接收事件，另外只回傳 165 網域清單這份**資料**（不是程式或規則，不會被當成程式碼執行） | ✅（ADR-040 後需在送審說明中揭露資料下載） |
| 單一用途 | 「瀏覽時的資安防護」包含 5 個模組，審查方可能認為範圍過廣 | ⚠️ 風險：送審時說明單一用途，必要時拆分或預設關閉次要模組 |

結論：權限與資料處理的**設計**已依政策調整；**送審程序本身未進行**（需要開發者帳號、公開的隱私權政策網址、商店素材），列入未完成清單。
