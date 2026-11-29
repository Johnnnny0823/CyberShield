# 真實 Chrome 安全回歸驗收（v0.1.2-alpha）

> **目的**：確認正式版 `extension/dist` 在套用 SF-1～SF-6 修補後，主要功能仍然正常，而且新的限制在真實 Chrome 中確實生效。E2E（Playwright 內建 Chromium＋測試版）**不能取代**這份驗收。
> **資料限制**：全程只用合成資料（例如身分證範例 `A123456789`）。**不要**在 AI 網站按送出，也**不要**開啟真實詐騙網站。
> **完成條件**：填好文末的紀錄表，全部通過後才建立 `v0.1.2-alpha`。約需 15 分鐘。

## 0. 準備

1. 確認 `docker compose ps` 中 `api` 為 `healthy`，再執行：
   ```powershell
   cd D:\CyberSC\extension; npm run build
   ```
   看到 `built dist/ (test=false)` 才往下做。
2. 在 `chrome://extensions` 找到 CyberShield 卡片，按「重新載入」（或重新「載入未封裝項目」並選 `dist`）。卡片上不應出現錯誤。
3. 開啟 Service Worker 主控台：卡片 →「檢查檢視：Service Worker」→ Console。以下簡稱 **SW 主控台**。

## 1. 設定儲存與 HTTPS 限制（SF-3）

1. 開啟設定頁，「API 網址」填 `http://127.0.0.1:8000`，按「儲存」→ 應顯示「已儲存」。
2. 改填 `http://192.168.1.10:8000`，按「儲存」→ 應顯示「**未儲存**：API 網址不安全（遠端 Dashboard 必須使用 https…）」。
3. 改填 `ftp://example.com`，按「儲存」→ 同樣顯示「未儲存」。
4. 重新整理設定頁 → 「API 網址」應仍是 `http://127.0.0.1:8000`，代表不安全的網址沒有被存下來。

## 2. 裝置綁定（SF-3）

1. 在 Dashboard「設定 → 瀏覽器裝置權杖」產生綁定碼。
2. 設定頁「API 網址」填 `http://example.com`，貼上綁定碼，按「用綁定碼連線」→ 應顯示「API 網址不安全，未連線」。
3. 把網址改回 `http://127.0.0.1:8000`，再按一次 → 應顯示「已連線到「…」」。
   - 綁定碼只會被嘗試一次；第 2 步沒有送出請求，所以同一組綁定碼仍可使用。
   - 如果顯示綁定碼無效，請重新產生一組再試。

## 3. 情資同步與自動封鎖（SF-6，回歸）

1. 按「立即同步情資」→ 應顯示「已同步 N 個網域」或「情資已是最新」。
2. 在 SW 主控台執行：
   ```js
   (await chrome.declarativeNetRequest.getDynamicRules()).length
   ```
   封鎖未啟用時應為 `0`。
3. 勾選自動封鎖 →「儲存」→ 在確認對話框按同意 → 規則數 > 0，popup 顯示已啟用。
4. 取消勾選 →「儲存」→ 規則數 `0`。
5. 再按一次「立即同步情資」→ 規則數**仍為 `0`**（同步不會重新打開封鎖）。

## 4. Privacy Shield（SF-2、SF-5，回歸）

1. 設定頁勾選**最上面的**「AI Privacy Shield：在 AI 網站輸入時偵測金鑰與個資」（不是「事件自動回報」那一項）→「儲存」→ 同意說明與權限。
2. 開啟清單中的一個 AI 網站（例如 `https://chatgpt.com`；不需登入也可以，只要有輸入框）。在輸入框打 `我的身分證 A123456789`，**不要送出** → 右下角應出現「AI Privacy Shield：送出前請注意」，內容包含「身分證字號 ×1」。
3. **網頁偽造點擊（SF-5）**：
   1. 在該分頁按 F12 → Console，上方 context 保持「top」，執行：
      ```js
      document.querySelector("cybershield-privacy").shadowRoot.querySelector(".i").click()
      ```
   2. 警示框應**仍然顯示**：合成點擊被忽略。
   3. 接著用滑鼠真的點「忽略」→ 警示框關閉。
4. 清空輸入框，改用**貼上**：先在記事本打 `A123456789` 並複製，再到輸入框按 Ctrl+V → 警示應出現。這是修正 ProseMirror 編輯器偵測不到貼上的部分。
5. 等警示出現後，用滑鼠點「遮罩敏感資料」→ 輸入框中的身分證字號被遮罩。
6. **內容腳本讀不到設定（SF-2）**：
   1. 同一個 Console，把上方 context 下拉選單切到「CyberShield 瀏覽器防護」（內容腳本），執行：
      ```js
      await chrome.storage.local.get("settings")
      ```
   2. 應出現錯誤「Access to storage is not allowed from this context.」。
7. **擴充功能頁仍可讀取（對照組）**：
   1. 在 **SW 主控台**執行：
      ```js
      Object.keys((await chrome.storage.local.get("settings")).settings)
      ```
   2. 應列出設定欄位名稱。
   3. **不要**把權杖值貼到任何地方。
8. 重新整理設定頁 →「本機統計（不上傳）」的 `tw_national_id` 次數，應比開始前多了第 3、5 步各 1 次。

## 5. 收尾

- 把 Privacy Shield 和自動封鎖改回你平常要用的狀態。
- 驗收用的 AI 網站分頁直接關閉，不要送出。

## 紀錄表（請填寫後交回）

| 步驟 | 結果（通過／失敗＋畫面文字） |
|---|---|
| Chrome 版本（`chrome://version`） | |
| 0 重新載入後沒有錯誤 | |
| 1.1 loopback http 可儲存 | |
| 1.2／1.3 遠端 http、ftp 顯示「未儲存」 | |
| 1.4 重新整理後仍是原網址 | |
| 2.2 不安全網址不連線 | |
| 2.3 loopback 綁定成功 | |
| 3.1 同步成功 | |
| 3.3 啟用後規則數 N | N = |
| 3.4／3.5 關閉後規則 0，同步後仍 0 | |
| 4.2 警示出現 | |
| 4.3 合成點擊無效，真實點擊有效 | |
| 4.4 貼上也會跳出警示 | |
| 4.5 遮罩成功 | |
| 4.6 內容腳本 storage 被拒 | |
| 4.7 SW 可讀取設定欄位 | |
| 4.8 統計增加 | |

## 這份驗收**不能**證明的事

- 已被入侵的 renderer 仍可在限流範圍內送出格式合法的假事件。
- 情資清單沒有數位簽章。
- Dashboard 如何呈現 `detail`。

這些項目都列在 `docs/SECURITY_FINDINGS.md` 的剩餘限制中。
