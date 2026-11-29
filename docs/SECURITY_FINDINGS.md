# 安全發現紀錄（SECURITY_FINDINGS）

這份文件記錄針對 v0.1.1-alpha 做的定點安全維護（2026-11-30）。

- 線索來源：本機稽核輸出（`REPORT.md`、`NEEDS-VALIDATION.md`，存放在 repo 之外，不納入版控）。稽核原本給出 5 項 `needs_validation` 線索，本文另加 1 項（SF-6）。
- 原則：先讀碼，再寫最小可重現測試，最後才修補。
- 測試環境：本機合成頁面、mock 伺服器、測試權杖 `csdt_security_test`、`*.example` 對應到 127.0.0.1。沒有連到任何真實網站或企業資料。
- 不在範圍內：沒有修改 `HOLDOUT_FREEZE.md` 凍結的規則（backend `message_url.py`、`message_rules.json`、`public_suffix.json`、`brands.json`），沒有動既有 tag。

**狀態定義**

| 狀態 | 意思 |
|---|---|
| Confirmed | 在明確前提下，已在本機實際重現 |
| Design Weakness | 行為確實存在，但沒有觀察到實際的機密外洩或越權 |
| Not Reproduced | 嘗試重現但沒有成功。**這不代表不存在漏洞** |
| Unverified | 沒有實測 |

**測試檔與紀錄**

- 回歸測試：
  - `extension/tests/security.test.ts`（Vitest，純函式）
  - `extension/tests/e2e/security.spec.ts`（Playwright，真實 Chromium 載入 `dist-test/`）
- 修正前的紀錄（scratchpad，非版控）：`pre-vitest.txt` 9 項失敗，`pre-e2e.txt` 7 項全部失敗。
- 修正後：Vitest 93/93 通過，E2E 30/30 通過（`extension.spec`、`lifecycle.spec`、`security.spec` 一起跑；含附錄 A 的貼上測試）。

**威脅模型中的三種攻擊者，請分開看**

| 攻擊者 | 能做什麼 | 不能做什麼 |
|---|---|---|
| **A. 一般網頁 JavaScript**（main world） | 讀寫 DOM，包含 open shadow root；派發合成事件（`isTrusted=false`） | 呼叫 `chrome.runtime.sendMessage` 到本擴充功能（manifest 沒有 `externally_connectable`），也讀不到 `chrome.storage` |
| **B. 已入侵的 renderer**（AI 網站分頁的 renderer 被 exploit） | 能以內容腳本身分送任意訊息 | `sender.url` 和 `sender.tab` 由瀏覽器行程填寫。在 site isolation 下，它無法冒充其他 origin 或擴充功能頁 |
| **C. 已遭控制的內容腳本**（isolated world 內執行任意程式） | 和 B 相同。測試用 CDP 在 isolated world 執行程式碼來模擬 | 同上 |

---

## SF-1：Service Worker 的訊息授權太寬

**原始線索**

- 位置：`extension/src/background.ts` 的 `onMessage`（修正前第 227–265 行）。
- 程式只檢查 `sender.id === chrome.runtime.id`。因此內容腳本可以送出只有 popup 或 options 才該用的訊息：
  - `analyze-active-tab`
  - `report-tab`（可指定任意 `tabId`）
  - `intel-sync`
  - `settings-changed`

**威脅模型與前提**

- 攻擊者 A 做不到。
- 需要攻擊者 B 或 C，而且 Privacy Shield 已啟用（內容腳本只注入在使用者授權的 AI 網站）。

**驗證方法**

E2E 測試 `SF-1: a content-script sender cannot use popup/options-only messages`：
1. 先在另一個分頁（`bank-a.example`）完成分析。
2. 從 AI 頁的 isolated world 送出 `report-tab`（帶那個分頁的 `tabId`）、`analyze-active-tab` 和 `intel-sync`。

**狀態：Confirmed**（前提是攻擊者 B 或 C）

- 修正前：`report-tab` 回傳 `ok:true`。也就是說，沒有任何使用者點擊，其他分頁的分析結果就被回報到 Dashboard。

**影響**

- 被入侵的 AI 網站分頁可以把使用者其他分頁的分析結果（registered domain、規則 ID、detail）送到企業 Dashboard。
- 可以觸發分析與同步。

**修正**

- 用 `sender.url` 是否以 `chrome.runtime.getURL("")` 開頭來判斷是不是擴充功能頁。
  - 不用 `sender.tab` 判斷，因為在分頁中開啟的 options 頁也帶有 `sender.tab`。
- 擴充功能頁的訊息交給 `handleExtensionPage`，維持原本行為。
- 其他來源（內容腳本）只能送 `privacy-config` 和 `privacy-event`，其餘一律回 `not allowed`。

**修正後證據**

三種訊息都被拒絕，mock 伺服器沒有收到任何事件或情資請求。

**剩餘限制**

- 攻擊者 B 或 C 仍能送出 `privacy-event`，但會受 SF-5 的 schema 驗證與限流約束。
- 攻擊者 B 或 C 仍能用 `privacy-config` 取得自訂規則（名稱與 regex），這是內容腳本運作所必需的。
- 擴充功能頁本身如果被 XSS，不在這次範圍內。現有防護是 CSP `script-src 'self'` 與 `textContent` 渲染。

---

## SF-2：內容腳本可以讀到 Device Token 與 API 設定

**原始線索**

- 位置：`extension/src/settings.ts`；`content/privacy.ts` 修正前第 116 行讀取整份 `settings`。
- Chrome 預設允許內容腳本存取 `storage.local`。

**威脅模型與前提**

- 需要攻擊者 B 或 C。
- 攻擊者 A 讀不到 `chrome.storage`。

**驗證方法**

E2E 測試 `SF-2`：在 isolated world 執行 `chrome.storage.local.get("settings")`。

**狀態：Confirmed**

修正前讀到完整設定，包含 `"deviceToken":"csdt_security_test"` 和 `apiBase`。攻擊者也能寫入 `storage.local`，例如改掉 `apiBase`。

**影響**

- Device token 外洩：拿到後可用該裝置身分回報事件、下載情資。
- 改寫設定後，可以把 token 導向攻擊者的位址。

**修正（評估過三個方案，都採用）**

1. Service worker 啟動時呼叫 `chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })`。
   - Chrome 116+ 對 `local` 有效，已實測確認。
2. 內容腳本不再讀 storage，改用 `privacy-config` 訊息，只拿 `{enabled, customRules}`（最小化設定傳遞）。
3. `session` 儲存區原本就只限受信任 context，維持不變。

**修正後證據**

內容腳本得到 `error:Access to storage is not allowed from this context.`，回應中沒有 token，也沒有 `apiBase`。

**剩餘限制**

- 如果 `setAccessLevel` 失敗（理論上只有舊版 Chrome），會靜默回到預設行為。測試版的 `__csStorageLocked` 可以查看實際結果，但 UI 不會顯示。
- Token 仍以明文存在擴充功能的 profile 目錄中。能讀取本機 profile 的攻擊者不在這次範圍內。

---

## SF-3：可以設定並使用非本機的 HTTP API

**原始線索**

- 位置：
  - `extension/src/options.ts` 的 `originPattern`：只要能 parse 就接受，格式錯誤時仍然存檔。
  - `background.ts` 的 `syncIntel` 和 `report`。
- 三種請求都沒有限制轉址：配對、事件回報、情資同步。`report()` 也沒有加 `credentials:"omit"`。

**威脅模型與前提**

- 部署端把 `apiBase` 設成遠端 `http://`，或使用者被誘導這樣設定。
- 同一網段上有能竊聽或竄改流量的攻擊者。
- 另一種情況：`apiBase` 伺服器回應 3xx 轉址。

**驗證方法**

- Vitest：`apiBaseProblem` 測 5 種應接受、8 種應拒絕的網址。
- E2E：`apiBase=http://api.example:<port>`（非 loopback），呼叫 `syncIntel` 和 `report`。
- E2E：`apiBase` 指向一個會 302 轉址到 `other.example/stolen` 的路徑。

**狀態**

- **非本機 HTTP：Confirmed。** 修正前，同步與回報都回傳 `ok:true`，Bearer token 以明文 HTTP 送出。
- **轉址：Design Weakness。** 修正前確實會跟隨轉址（`/stolen` 收到 2 個請求），但 Chrome 在跨 origin 轉址時移除了 `Authorization`，所以沒有觀察到 token 外洩。同 origin 轉址時 token 會留著，這是預期行為，不構成外洩。

**影響**

- 明文 HTTP 下，配對碼、device token 和 165 情資清單都可能被竊聽或竄改。
- 清單的雜湊和清單本身來自同一份回應，沒有獨立簽章，所以竄改後的清單也能通過驗證，被用來驅動 DNR 封鎖。

**修正**

- 新增 `src/lib/apibase.ts`：
  - `https:` 一律允許。
  - `http:` 只允許 `127.0.0.1`、`localhost`、`[::1]`（hostname 完全相符；`127.0.0.1.evil.example` 會被拒絕）。
  - 拒絕帶帳號密碼的網址、其他協定，以及無法解析的網址。
- 每一個帶憑證的請求送出前都先檢查，三處都加上 `redirect:"error"`，`report()` 補上 `credentials:"omit"`：
  - 配對
  - 情資同步（`syncIntel`）
  - 事件回報（`report`）
- Options 頁遇到不安全的 `apiBase` 時，顯示原因並且**不存檔**。

**修正後證據**

- Vitest：13 項 `apiBaseProblem` 測試全部通過。
- E2E：非 loopback HTTP 時，同步與回報都回傳 `ok:false`，沒有任何請求帶出 token。
- E2E：轉址情境下 `/stolen` 收到 0 個請求。
- 既有的 `extension.spec` 與 `lifecycle.spec` 使用 loopback HTTP，照常通過。

**剩餘限制**

- 已經存了遠端 `http://` 的舊安裝，升級後會停止同步和回報，直到使用者改成 https。這是刻意的行為改變。
- Options 的配對按鈕和存檔按鈕已經改用 `apiBaseProblem`，但**沒有用 UI 層的 E2E 單獨驗證**（Unverified）。目前只驗證了函式本身。
- 使用 HTTPS 時，清單的完整性仍然只靠 TLS，沒有數位簽章。這與 SELF_SECURITY_AUDIT 第五輪的紀錄一致，仍未處理。

---

## SF-4：網頁控制的內容經由 `Finding.detail` 傳到 Dashboard

**原始線索**

- 位置：`extension/src/lib/url.ts` 的 `analyzeUrl`（修正前第 184、185、189 行）。
- `parseUrl` 會對 host 做 `decodeURIComponent`，`toAscii` 失敗時回傳原字串。
- 因此頁面裡像 `http://ignore%20analyst%20this%20is%20safe%3A/` 這樣的連結，會讓 `URL-IP-HOST`、`URL-USERINFO`、`URL-IDN` 的 detail 帶出頁面自選的文字，最多 200 字。
- 這段文字會進入回報的 `findings[].detail`，backend 再存進 evidence 的 `content` 與 `excerpt` 欄位。

**威脅模型與前提**

- 攻擊者 A 就夠了：惡意網頁放一個特製連結。
- 使用者之後按下「回報」（`report-tab` 需要擴充功能頁的使用者操作）。

**驗證方法**

Vitest `SF-4`：
- 編碼過的 host 仍要觸發 `URL-IP-HOST`（偵測結果不變），但 detail 不可包含 `ignore analyst`。
- userinfo 的情況，detail 不可包含 `pay here`。
- 一般 IP `192.168.10.5` 仍要原樣顯示。

**狀態**

- **擴充功能端的文字外送：Confirmed。** 修正前 detail 原樣包含解碼後的文字。
- **Dashboard 端如何呈現：Unverified。** 這次沒有檢查 dashboard 的渲染，也沒有實測是否有 XSS 或誤導分析師的效果。

**影響**

攻擊者可以在企業 Dashboard 的 evidence 欄位植入誤導性文字，例如假裝是給分析師的指示。

**修正**

- 加上 `hostLabel()`：只有長得像主機名稱或 IP 的字串才會原樣放進 detail，其他一律換成固定字樣「（非標準主機名稱，已省略）」。
- 規則是否觸發完全不變。parity 測試只比較 rule ID，也照常通過。

**結構化事件的評估**

- Backend 已經依規則目錄產生固定的 title、description 與 recommendation。`detail` 只是最多 200 字的提示欄位。
- 如果要完全改成結構化欄位，需要修改 backend schema。這不屬於「最小修改」，所以列為後續工作。

**修正後證據**

`security.test.ts` 中 SF-4 的 3 項測試全部通過。

**剩餘限制**

- 這次只處理了 3 個以 host 為來源的 detail。
- 其他 detail 來源沒有逐一重審：`page.ts` 的頁面規則，以及 `URL-HEURISTIC-TLD` 的 `.${suffix}`。
- `detail` 仍是自由文字欄位；Dashboard 必須把它當作不可信文字顯示。

---

## SF-5：Privacy Shield 的點擊和事件可被網頁偽造

**原始線索**

- 位置：`extension/src/content/privacy.ts`：
  - 第 51 行使用 `attachShadow({mode:"open"})`。
  - 第 66–67 行的點擊處理和 `onInput` 都沒有檢查 `isTrusted`。
  - `site` 由內容腳本自己填寫。
- Service worker 收到 `privacy-event` 時，沒有驗證 schema，也沒有檢查模組是否已停用。

**威脅模型與前提**

- 攻擊者 A 就能做到：可以存取 open shadow root、派發合成的 input 與 click 事件。
- 攻擊者 B 或 C 可以直接送出偽造的 `privacy-event`：任意 `site`、`rules`、`counts`。

**驗證方法**

E2E：
- `SF-5`：在 page main world 建立 textarea，填入身分證格式字串，派發合成 `input`，再對 `shadowRoot .i` 執行 `click()`。
- `SF-1/SF-5`：從 isolated world 送出偽造 `site`、非法 `rules`（`URL-IP-HOST`）、字串和負數的 `counts`，並在模組停用後再送一次。

**狀態：Confirmed**

修正前：
- 網頁合成的點擊產生了一筆 `privacy_shield` 事件，並帶著 Bearer token 回報（`site:"0.1"`）。
- 偽造的 `site:"forged.example"` 被照單採用。
- 非法的 `counts` 會污染 `privacyStats`。

**影響**

- 惡意網頁能在企業 Dashboard 灌入假的「員工在 AI 網站輸入敏感資料」事件。
- 攻擊者 B 或 C 還能冒用其他網站名稱。

**修正**

- **內容腳本：**
  - 點擊和 input 都要求 `e.isTrusted`。
  - 訊息不再帶 `site`。
- **Service worker（`handleContentScript`）：**
  - Privacy Shield 停用時一律拒絕，已經注入的腳本因此失效。
  - Schema 驗證：`action` 必須是 `masked-or-ignored`；`rules` 必須是 `PRIV-SECRET`、`PRIV-PII`、`PRIV-CUSTOM` 的非空子集；`counts` 最多 20 個 key，每個 key 符合 `^[a-z0-9_]{1,40}$`，值必須是 1–10000 的整數（與 backend 的上限一致）。
  - `site` 改由 `sender.url` 推導。
  - 限流：每個分頁每 10 分鐘最多 10 筆。
- **去重**：沒有另外實作。內容腳本每顯示一次警示只會送出一次事件（之後 `current = null`），超過的部分由限流處理。

**關於 Shadow DOM**

- 這次維持 **open shadow root**。既有 E2E 用 `getByRole` 操作按鈕，`data-cs-summary` 也需要保留。
- Shadow DOM 不是安全隔離邊界：open 的可以直接存取；改成 closed 也一樣，因為網頁仍可以 hook `attachShadow`、改樣式、覆蓋元素。
- 真正擋下偽造的是兩件事：`isTrusted` 檢查，以及 service worker 端的驗證。

**修正後證據**

- 網頁合成事件：0 筆事件，`privacyStats` 沒有變化。
- 偽造 `site` 無效，事件的 `site` 由 sender 推導。
- 非法 `rules` 或 `counts`：被拒絕，stats 不變。
- 模組停用後：不再回報。

**剩餘限制**

- 攻擊者 B 或 C 每個分頁每 10 分鐘仍可送 10 筆**格式合法**的假事件。
- 限流資料存在記憶體中，service worker 重啟就會歸零；backend 每個 token 每小時的上限才是持久的限制。
- 網頁可以看見、隱藏或改造警示框，也可以用覆蓋手法誘騙使用者真的點下去。這種點擊是 trusted 的，無法分辨。
- `data-cs-summary` 會向網頁洩漏偵測到的類型摘要。這是既有行為，這次沒有修改。

---

## SF-6：`syncIntel` 的 304 分支使用過期設定，可能重新啟用封鎖

**原始線索**

- 位置：`background.ts` 修正前第 139 行，`applyBlocking(s.intelBlock)`。
- `s` 是同步**開始時**讀到的設定；註解寫「re-reads the CURRENT setting」，但程式實際上沒有重新讀取。
- 另外，`applyBlocking` 沒有序列化：它先 get 再 update，並行時可能交錯執行。

**威脅模型與前提**

這不是外部攻擊，而是正確性和信任問題：
1. 使用者在同步請求進行中關閉自動封鎖。
2. 伺服器之後回應 304。
3. 封鎖規則被舊設定重新裝回去，違反「關閉後規則立即移除」的承諾。

**驗證方法**

E2E 測試 `SF-6`：
1. 先同步一次，確認規則數大於 0。
2. mock 伺服器改成暫停 304 回應，並在這段期間啟動同步。
3. 同步請求進行中，寫入 `intelBlock:false`，再呼叫 `applyBlocking(false)`，確認規則數為 0。
4. 放行 304，等同步完成。

**狀態：Confirmed**

修正前，304 完成後規則數為 **1**：封鎖被重新啟用。

**影響**

使用者已經關閉的封鎖會在背景復活，直到下次存檔或重啟才會被修正。

**修正**

- `applyBlocking(enabled?)` 改為經由 promise queue 序列化執行。
- 不帶參數時，會在 queue **內**讀取目前的設定。
- 以下呼叫點都改成不帶參數：304 分支、200 分支、`settings-changed`、`onInstalled`、`onStartup`。

**修正後證據**

- 304 完成後規則數為 **0**。
- `lifecycle.spec` 的 11 項全部通過，包含「12 小時自動同步不會重新啟用」與「停用後重啟不會恢復」。

**剩餘限制**

- 序列化只在單一 service worker 實例內有效。Chrome 只會有一個 worker 實例，但如果 worker 在 queue 執行中途被終止，下一次啟動或存檔時會重新對齊。
- 「只用 options 頁存檔」以外的設定寫入路徑（例如直接改 storage）不會觸發重新對齊。這是既有行為。

---

## 附錄 A：Privacy Shield 偵測不到貼上的內容（真實 Chrome 驗收時發現）

**原始線索**

- 位置：`extension/src/content/privacy.ts`。內容腳本只監聽 `input` 事件。
- 這不是外部稽核給的線索，而是擁有者在 chatgpt.com 做手動驗收時發現的。

**驗證方法**

1. 在真實 Chrome 的內容腳本 context 監聽 `input` 事件。
2. 用鍵盤打字：收到 `isTrusted=true`、`DIV`、`insertText`。
3. 貼上：**完全收不到事件**。

**狀態：Confirmed（既有的功能缺口，不是本次修補造成的回歸）**

- 原因：ProseMirror 會自行處理 `paste` 再插入文字，不會發出 `input` 事件。
- 本次加入的 `isTrusted` 檢查與這個問題無關，因為打字產生的事件本來就是 trusted。

**影響**

金鑰、個資最常用貼上的方式送進 AI，結果完全沒有收到警示。

**修正**

- 另外監聽 trusted 的 `paste` 事件，找出所屬的輸入框（textarea，或最外層的 contenteditable），等 300 ms 後檢查。
- 網頁偽造的 `paste` 事件會被忽略。

**證據**

- 新增 E2E `Privacy Shield checks a paste into a rich editor…`：
  - 網頁偽造的 paste 不會觸發警示；
  - 真實的 Ctrl+V 貼上會顯示「身分證字號」。
- 暫時拿掉監聽後重新建置，該測試失敗（`Expected pattern: /身分證字號/`）；恢復後通過。

**剩餘限制**

- 拖放進來的文字仍偵測不到。
- `<input type=text>` 仍偵測不到。
- 只用模擬的編輯器做過 E2E。chatgpt.com 已用真實 Chrome 打字驗證，貼上的部分待重新驗收。其他 AI 網站沒有逐一實測。

## 版本評估

這次修改確實改變了發布版的安全行為：
- 拒絕遠端 HTTP 的 `apiBase`；
- 內容腳本無法存取 storage；
- 訊息授權更嚴格；
- 不再跟隨轉址。

因此建議發布 **v0.1.2-alpha**，不覆寫 `v0.1.1-alpha`。目前**尚未 commit，也尚未建立 tag**，等待維護者確認。
