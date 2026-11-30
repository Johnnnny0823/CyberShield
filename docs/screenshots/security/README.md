# 資安與工程視覺證據索引

這一頁補充 [Casebook](../../CASEBOOK.md) 的畫面證據。

**原則**

- 畫面都來自真實系統、真實測試或真實 CI，沒有修圖，也沒有用假畫面替代。
- 敏感資料一律是合成的：
  - `ghp_Zq9…` 權杖與身分證字號 `A123456789` 沿用 E2E 測試的合成值；
  - 網域都是 `*.example`，由瀏覽器對應到 `127.0.0.1`，沒有連線到任何真實網站。
- 拿不到的畫面標為「未錄製」。
- v0.1.3-alpha Release 的示範影片、GIF 與既有截圖（`docs/demo/`、`docs/screenshots/`）都沒有更動。

**共同環境**

| 項目 | 值 |
|---|---|
| 日期 | 2026-11-30 |
| 程式版本 | `main@19b13a6`。這是 **main**，不是 `v0.1.3-alpha`：v0.1.3-alpha 之後，`extension/` 只多了 `.npmrc`（ADR-044），程式碼沒有改 |
| CI | GitHub Actions run [46445611725](https://github.com/Johnnnny0823/CyberShield/actions/runs/46445611725)，ubuntu-24.04 |
| 擴充功能畫面 | Playwright Chromium 159（headless）載入擴充功能的 **test build**（`dist-test`，只有本機 fixture 的主機權限與正式版不同）；fixture 頁與 mock API 跑在 `127.0.0.1` |

## 證據類型

| 類型 | 定義 | 本頁項目 |
|---|---|---|
| **Live System Screenshot** | 對正在運行的 CyberShield 系統（Docker 堆疊）截圖 | 本頁沒有；既有的 [docs/screenshots/](../) 01–11 屬於此類 |
| **CI Evidence** | GitHub Actions 網頁本身的截圖 | #1 |
| **Rendered CI Log** | 把 `gh run view --log` 的原始日誌行排版後截圖，不是 GitHub 網頁 | #2、#3 |
| **Controlled Test Environment** | Playwright Chromium＋擴充功能 test build＋本機合成 fixture 與 mock API | #4–#9 |

## 證據清單

| # | 類型 | 檔案 | 內容 | 來源 | 範圍與限制 |
|---|---|---|---|---|---|
| 1 | CI Evidence | [ci-1-main-run-summary.png](ci-1-main-run-summary.png) | main 最新 CI，Backend、Frontend、Extension 三個 job 全部成功 | GitHub 公開的 run 頁面（未登入時擷取） | 公開頁面未登入時看不到日誌（右上角顯示 “Sign in to view logs”），日誌見 #2、#3 |
| 2 | Rendered CI Log | [ci-2-hardened-npm-log.png](ci-2-hardened-npm-log.png) | `ignore-scripts` 斷言 → `npm ci` → `npm audit signatures`：extension 48 個套件有 verified registry signatures、25 個有 verified attestations；frontend 354／88 | `gh run view 46445611725 --log --job <id>` 的原始日誌行，在本機排成終端機樣式後截圖 | 日誌行未改寫，只移除 ANSI 色碼與「工作／步驟」欄，⋮ 表示省略的行。斷言步驟成功時不輸出任何文字，它的證據是下一步有繼續執行。這不是 GitHub 網頁本身的截圖 |
| 3 | Rendered CI Log | [ci-3-sf-regression-log.png](ci-3-sf-regression-log.png) | Vitest 96 passed（含 `security.test.ts` 16 項）；Chromium E2E 30 passed，列出 `security.spec.ts` 的 SF-1、SF-2、SF-3、SF-5、SF-6 與貼上回歸；pytest 277 passed／1 skipped；研究凍結檢查 OK；pip-audit 沒有已知弱點 | 同 #2 | SF-4 是 Dashboard 端呈現問題，只有單元測試，見 [SEC-14](../../CASEBOOK.md#sec-14)。skipped 那 1 項是 Windows PowerShell 測試，在 Linux runner 上本來就不會執行 |
| 4 | Controlled Test Environment | [privacy-shield-1-warning.png](privacy-shield-1-warning.png) | AI Privacy Shield 在本機偵測到「密碼／金鑰設定 ×1、身分證字號 ×1」，跳出警示 | 擴充功能 test build＋repo 內的 `tests/fixtures/fake-ai.html`（合成的 AI 聊天頁） | **不是真實 Chrome，也不是真實 AI 網站**。真實 Chrome 驗收由擁有者手動執行，結果以文字紀錄在 [CHROME_SECURITY_REGRESSION](../../CHROME_SECURITY_REGRESSION.md)；真實 Chrome 的截圖**未錄製** |
| 5 | Controlled Test Environment | [privacy-shield-2-masked.png](privacy-shield-2-masked.png) | 按「遮罩敏感資料」後，輸入框只剩遮罩標記 | 同 #4 | 畫面上的 `[已遮罩:password_assignment]` 顯示了內部代碼，已記為 [UX-08](../../CASEBOOK.md#ux-08)（Open） |
| 6 | Controlled Test Environment | [scamlens-1-synthetic-phish-page.png](scamlens-1-synthetic-phish-page.png) | 合成釣魚頁 `login-portal.example`（`tests/fixtures/phish.html`） | 同 #4 | ScamLens 的分析結果是 service worker 的 `analyzeTab()` 實際回傳值，也就是 popup「分析此頁」按鈕呼叫的同一個函式。結果存在 [capture-results.json](capture-results.json)：level `high`，含 `PAGE-PASSWORD-NO-TLS`、`PAGE-BRAND-LOGIN`、`PAGE-FORM-CROSS-DOMAIN`、`AGENT-INJECTION` 等 8 項。**popup 顯示結果的畫面未錄製**：headless 測試沒有工具列可以按（與 [示範影片](../../demo/RECORDING_GUIDE.md) 的限制相同） |
| 7 | Controlled Test Environment | [intel-1-options-blocking-enabled.png](intel-1-options-blocking-enabled.png) | 在真實的設定頁勾選自動封鎖、確認後儲存，顯示「自動封鎖已啟用（1 條規則）」；頁尾「本機統計」顯示 #4 偵測到的兩個類別 | 同 #4；mock API 提供合成的 165 清單（`blocked-site.example`、`listed-only.example` 兩個網域） | 清單是合成的，不是警政署資料。比對 `listed-only.example` 時出現 `INTEL-TW165-DOMAIN`（見 capture-results.json）。「自訂：password_assignment」是 UX-08 的另一個表現 |
| 8 | Controlled Test Environment | [intel-2-popup-status.png](intel-2-popup-status.png) | popup 依實際規則數顯示「已啟用自動封鎖」 | 同 #7 | popup 是用分頁開啟的 `popup.html`，不是點工具列打開的 |
| 9 | Controlled Test Environment | [intel-3-blocked-navigation.png](intel-3-blocked-navigation.png) | 前往清單上的 `blocked-site.example`，被 Chrome 的 declarativeNetRequest 擋下（`ERR_BLOCKED_BY_CLIENT`） | 同 #7 | 這是 Chromium 內建的封鎖頁 |
| 10 | — | Casebook 頁面 | — | **未錄製** | 尚未錄製 GitHub 渲染畫面 |

`capture-results.json` 是擷取當下的原始輸出，包括：

- 瀏覽器版本；
- ScamLens 回傳值；
- 同意對話框文字；
- 送往 mock API 的事件數：`0`，因為自動回報是關閉的。

## 重現方式

- **CI 證據（#1–#3）**：
  - 用 `gh run view 46445611725 --log --job <id>` 下載日誌；
  - 日誌行與上方圖片一一對應。
- **擴充功能畫面（#4–#9）**：
  - 用 `npm run build:test` 建置 test build；
  - 以 `tests/e2e/extension.spec.ts` 與 `lifecycle.spec.ts` 相同的方式載入擴充功能、fixture 與 mock API，再對頁面截圖；
  - 擷取腳本放在 repo 外的工作目錄，沒有加入 repo；
  - 斷言以 CI 的 E2E 為準，截圖只是輔助。

## 未錄製的畫面

| 畫面 | 原因 |
|---|---|
| 真實 Chrome＋真實 AI 網站上的 Privacy Shield | 需要擁有者的瀏覽器與帳號；自動化工具不應登入真實 AI 服務。擁有者已手動驗收並留有文字紀錄 |
| 點工具列 popup 後的 ScamLens 結果畫面 | headless 環境無法點擊工具列 |
| Casebook 在 GitHub 上的渲染畫面 | 尚未錄製 GitHub 渲染畫面 |

## Security & Engineering Deep Dive 分鏡（60–90 秒，僅規劃，未錄製）

| 秒數 | 畫面 | 字幕重點 |
|---|---|---|
| 0–8 | Casebook 數量表 | 52 個真實案例，不只有資安漏洞，也有供應鏈、工程與研究限制 |
| 8–22 | #4 → #5 Privacy Shield 警示與遮罩 | 在本機偵測、在本機遮罩，原文不會送出（SEC-15、BUG-04） |
| 22–34 | #6 → #9 合成釣魚頁 → 165 清單封鎖 | 只有使用者同意後才封鎖；比對在瀏覽器內完成 |
| 34–50 | #3 SF 回歸日誌 | 自我審查找到 SF-1～SF-6，每一項都有會失敗的回歸測試 |
| 50–64 | #2 Hardened npm 日誌 | 停用安裝腳本＋驗證簽章：能擋什麼、不能擋什麼（SC-01） |
| 64–80 | RES-01／RES-02 數字 | 負面結果也保留：組合條件沒有優於單一規則；165 召回修正前 0.38%、修正後 0.10%（同一分母，無法逐項歸因） |
| 80–90 | Open 清單 | 仍未解決：SEC-17、SC-02、UX-06、UX-08 |

錄製時只使用上表的真實畫面，不加入模擬的成功畫面。
