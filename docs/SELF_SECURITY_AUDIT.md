# 系統自身安全稽核（SELF_SECURITY_AUDIT）

> 範圍：CyberShield AI 自身（API、資料庫、worker、前端、聯防原型；擴充功能與知識庫在實作後補入）。方法：逐項讀程式碼＋撰寫可重複的回歸測試＋依賴弱點掃描。只在本機與隔離的測試資料庫進行。
> **通過下列測試不等於系統已證明安全**；這是一份已知檢查項目與已知弱點的清單，會隨版本更新。

## 第一輪：2026-11-29（Phase 2 M1）

### 發現並修正

| # | 項目 | 發現 | 修正 | 證據 |
|---|---|---|---|---|
| S1 | 身分驗證：密碼噴灑 | 登入失敗限制只依帳號計算；同一來源可對大量帳號各試一次常見密碼，永遠不會被擋 | 新增「同一來源位址（雜湊）」失敗次數上限 `CS_LOGIN_IP_MAX_FAILURES`（預設 20／15 分鐘） | `tests/integration/test_self_security.py::test_password_spraying_from_one_address_is_throttled` |
| S2 | 稽核紀錄完整性 | 雜湊鏈在並行寫入時，兩筆紀錄可能讀到同一個前一筆雜湊而分叉 | 每次寫入前取得以租戶為鍵的交易層級 advisory lock | `test_audit_chain_stays_linear_under_concurrent_writes`（4 執行緒 × 10 筆，鏈有效且無重複父節點） |
| S3 | 租戶隔離（跨租戶寫入） | 合成租戶擁有者從 UI 執行聯防輪次時，ADR-013 回饋會替**其他租戶**的發現事項加上旗標 | UI 輪次只對呼叫者自己的租戶套用回饋；其他企業需自行執行（`client_apply_feedback`） | `test_federation_round_from_ui_does_not_modify_other_tenants` |

### 已檢查、目前無發現

| 項目 | 檢查方式 | 結果 |
|---|---|---|
| 密碼儲存 | 讀碼＋測試 | argon2id；使用者不存在時仍執行一次雜湊以平衡時間 |
| Session | 讀碼＋測試 | 256-bit 隨機權杖只存 SHA-256；HttpOnly、SameSite=Lax、Secure 可設定（正式環境預設開啟）；登出即失效 |
| CSRF | 測試 | 雙重提交權杖並綁定 session |
| RBAC 與跨租戶存取 | 測試 | 跨租戶一律 404；ORM 條件＋PostgreSQL RLS 兩層；原生 SQL 也無法跨租戶讀寫 |
| 輸入驗證與上傳 | 測試 | Pydantic 長度與型別限制；壓縮檔路徑穿越、符號連結、壓縮炸彈、檔案數上限皆拒絕 |
| 不可信內容執行 | 測試 | 掃描不執行受檢程式（canary 檔案未產生）；MCP 稽核不啟動子行程 |
| 對外連線 | 容器實測 | worker 位於 internal 網路，對外連線與 DNS 皆失敗 |
| 日誌與秘密 | 測試 | 日誌遮蔽過濾器；MCP 秘密不進資料庫、API 回應、稽核紀錄 |
| 錯誤處理 | 讀碼 | 未處理例外只回「伺服器內部錯誤」，不洩漏堆疊 |
| 依賴弱點 | `uvx pip-audit -r <uv export>`；`npm audit` | 2026-11-29：Python 0 個已知弱點；npm（含 dev）0 個 |
| 預設帳密 | 讀碼 | 程式碼無預設資料庫帳密；示範密碼只來自環境變數 |

### 仍存在、未修正的已知弱點（風險接受或列入後續）

| # | 弱點 | 影響 | 現況／後續 |
|---|---|---|---|
| K1 | ~~前端 CSP 需要 `'unsafe-inline'`~~ | — | **ADR-046（分支，未合併）改為靜態 `script-src 'self'`，不再使用 nonce，見 `frontend/security-headers.mjs`。** **已解決（2026-11-29）**：`src/proxy.ts` 每次請求產生 nonce，`script-src 'self' 'nonce-…' 'strict-dynamic'`，頁面改為動態渲染；`style-src` 仍保留 `'unsafe-inline'`（React 行內樣式無法帶 nonce，樣式不能執行程式） |
| K2 | ~~無多因素驗證、無密碼重設流程~~ | — | **已大致解決（2026-11-29，ADR-033）**：TOTP 兩步驟驗證＋備用碼、自行改密碼、一次性邀請與重設連結、擁有者救援指令。仍未做：強制啟用政策、passkey、外洩密碼線上查詢 |
| K3 | 聯防節點共用 bearer token、無 mTLS | 同主機模擬中可冒充參與者 | 研究原型限制（THREAT_MODEL T20） |
| K4 | `.env` 以明文存放資料庫密碼與權杖 | 主機被入侵即外洩 | **部分處理（2026-11-29）**：API 啟動時若仍是 `.env.example` 的 `change-me` 值或金鑰長度不足即拒絕啟動。明文存放仍在；正式部署應改用秘密管理服務 |
| K5 | 速率限制存在資料庫、依來源位址 | 分散式來源仍可繞過；反向代理後需正確設定 `--proxy-headers` | 已於 uvicorn 啟用 proxy headers；正式部署需信任代理設定 |
| K6 | 稽核雜湊鏈存在同一資料庫 | 擁有資料庫管理者權限者可重寫整條鏈 | **已提供外部錨定（2026-11-29）**：`audit-anchor` 把各企業鏈尾寫到資料庫外的檔案、`audit-verify` 比對；稽核頁顯示鏈尾雜湊供複製。仍需有人**定期**錨定並把檔案存在別處，系統本身無法強制 |

## 第二輪：2026-11-29（Phase 2 M2–M5 新增的攻擊面）

| 項目 | 檢查方式 | 結果 |
|---|---|---|
| 擴充功能權限 | E2E 讀取正式版 manifest | 只有 `activeTab`、`scripting`、`storage`；無主機權限、無靜態內容腳本；`management` 與網站權限皆為選用 |
| 擴充功能資料外流 | E2E 攔截所有網路請求 | 使用者輸入的秘密與身分證字號不出現在任何請求；回報只含 5 個欄位 |
| 擴充功能訊息來源 | 讀碼 | `onMessage` 只接受本擴充功能的 `sender.id` |
| 裝置權杖 | 整合測試（10 項） | 只存雜湊、只能寫入（讀取 API 一律 401）、撤銷／過期即失效、不能寫入其他租戶、速率限制、禁止多餘欄位與完整網址、嚴重度由伺服器決定 |
| 知識庫污染 | 整合測試 | 應用程式角色對知識庫 UPDATE／DELETE／INSERT 皆 permission denied；link-only 來源不能提供段落 |
| 知識庫內容當指令 | 讀碼 | 沒有模型讀取知識庫；只當純文字顯示 |
| 查詢注入 | 整合測試 | 搜尋字串以參數綁定，含 SQL 片段的查詢不影響資料 |
| 聯防信任模型 | 單元測試（7 項） | 溢位設定被拒、重複提交被拒；**以測試示範**串通推論、節點全部串通、節點竄改不被偵測三項限制 |
| 第三方事件時間軸（ADR-031） | 整合＋單元＋E2E 測試 | 應用程式角色對 `kb_incidents` 只能讀；非 http(s) 連結在匯入、更新、前端三處皆拒絕；篩選參數為封閉詞彙、關鍵字跳脫 LIKE 萬用字元；更新驗證失敗不寫檔 |
| 跨系統資料流 | 整合測試 | 瀏覽器事件→發現→排序→關聯→應變建議→Dashboard→聯防，全程不含原始內容 |
| 依賴 | `npm audit`（extension，含 dev） | 2026-11-29：0 個已知弱點 |

### 新增的已知弱點

| # | 弱點 | 現況 |
|---|---|---|
| K11 | ~~擴充功能宣告寬鬆的選用主機權限（`https://*/*`）以連線使用者設定的 API~~ | **已解決（2026-11-29）**：改為後端僅對事件端點開放 CORS，manifest 不再宣告任何寬鬆主機樣式（E2E 斷言） |
| K7 | 裝置權杖存在 `chrome.storage.local`（未加密） | 權杖只能寫入；本機惡意程式可竊取並注入待確認事件。**2026-11-29 部分改善**：改以 10 分鐘單次綁定碼交換權杖，長權杖不再經過剪貼簿或通訊軟體；本機儲存未加密的問題仍在 |
| K8 | Privacy Shield 橫幅使用 open shadow root（為了可測試） | 頁面腳本可讀橫幅文字，但其中只有類別次數 |
| K9 | ~~使用者自訂正規表示式可能造成回溯過慢（ReDoS）~~ | **已處理（2026-11-29）**：靜態拒絕反向參照、前後查找、巢狀重複、超過 2 個不限次數重複、上限 > 100；存檔前以惡意輸入實測（> 10 ms 拒絕）；執行時只掃前 5,000 字、單條超過 50 ms 即停用。仍為啟發式，非形式證明 |
| K10 | ~~知識庫中 NIST／CISA 的授權狀態為假設~~ | **已解決（2026-11-29）**：NIST 版權聲明與 CISA 指南 TLP:CLEAR 標示已核對；16 段原文在 PDF 全文中逐字比對通過 |

## 第三輪：2026-11-29（帳號安全，ADR-033）

| # | 項目 | 發現 | 修正 | 證據 |
|---|---|---|---|---|
| S4 | 成員管理：未經同意綁定他人帳號 | `POST /api/users` 遇到已存在的電子郵件時，直接把該帳號加入呼叫者的企業，對方不知情（可用於社交工程或混淆） | 移除該端點，改為邀請連結；已有帳號者必須輸入自己的密碼才能加入 | `test_existing_account_must_prove_ownership_to_join`、`test_invitation_rules` |
| S5 | 管理者知道成員密碼 | 舊流程由管理者設定成員密碼 | 一次性連結由本人設定；token 只存雜湊、放在網址 `#` 片段、讀取後自動從網址列移除 | `test_invitation_flow_member_chooses_own_password`、E2E `account.spec.ts` |

| 項目 | 檢查方式 | 結果 |
|---|---|---|
| 密碼規則 | 單元＋整合測試 | 依 NIST SP 800-63B-4：≥ 15 字元、NFC、無組合規則、整串黑名單；改密碼後其他裝置登出 |
| TOTP | RFC 6238 官方測試向量（5 組）＋整合測試 | 時間步驟不可重用、±1 步容許時鐘誤差、秘密加密且綁定使用者（搬到他人帳號無法解密） |
| 第二步驟暴力嘗試 | 整合測試 | 每個挑戰最多 5 次、5 分鐘過期；失敗計入帳號與來源限流 |
| 一次性連結 | 整合測試 | 單次使用、過期失效、新邀請取代舊邀請、RLS 隔離、跨企業 404、不可對自己或較高角色操作 |
| 稽核 | 整合測試 | 帳號事件皆寫入稽核紀錄，內容不含密碼、電子郵件明文、秘密或備用碼 |

### ADR-034（同日）：8 字元密碼的保護路徑

| 情境 | 控制 | 證據 |
|---|---|---|
| 啟用兩步驟驗證後改用 8–14 字元密碼 | 允許；仍整串比對 8–14 字元常見密碼黑名單 | `test_minimum_is_8_with_two_step_verification_and_15_without`、`test_short_password_allowed_after_enabling_mfa_and_flagged` |
| 自行停用兩步驟驗證 | 須同時設定 15 字元以上新密碼 | `test_short_password_allowed_after_enabling_mfa_and_flagged` |
| 管理者重設成員的兩步驟驗證 | 短密碼成員立即登出並產生重設連結；之前以短密碼登入一律拒絕 | `test_admin_mfa_reset_of_short_password_forces_reset_link` |
| 重設連結 | 依帳號目前是否有兩步驟驗證決定 8 或 15 | `test_reset_link_for_mfa_user_allows_8` |

## 第七輪：2026-11-30（v0.1.1-alpha 定點安全維護：擴充功能信任邊界）

- 依據：外部稽核工具給出的 5 項 `needs_validation` 線索，加上 1 項自查（304 競態）。
- 每項都先寫最小重現測試，確認重現後才修。完整紀錄（威脅模型、修正前後證據、剩餘限制）見 [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md)。
- 攻擊者模型分三種：一般網頁 JS、已入侵的 renderer、已遭控制的內容腳本。一般網頁 JS 無法對本擴充功能送訊息（沒有 `externally_connectable`）。

| # | 項目 | 狀態 | 修正 | 證據（修正前 → 修正後） |
|---|---|---|---|---|
| SF-1 | 內容腳本可以送出 popup／options 專用的訊息 | Confirmed（前提：renderer 或內容腳本已被控制） | 依 `sender.url` 判斷是否為擴充功能頁；內容腳本只能送 `privacy-config` 和 `privacy-event` | `report-tab` 回傳 `ok:true` → 被拒，沒有送出任何請求 |
| SF-2 | 內容腳本可以讀寫含 token 的 `storage.local` | Confirmed | 用 `setAccessLevel(TRUSTED_CONTEXTS)` 限制存取；內容腳本只透過訊息取得 `{enabled, customRules}` | 讀到 `deviceToken` → `Access to storage is not allowed from this context.` |
| SF-3 | 可以設定並使用非 loopback 的 HTTP `apiBase`；請求會跟隨轉址 | HTTP 部分 Confirmed；轉址屬 Design Weakness（Chrome 已移除 `Authorization`） | 新增 `lib/apibase.ts`：只允許 https，http 只限 loopback；每個請求送出前都檢查，並加上 `redirect:"error"`；options 頁不儲存不安全的網址 | 同步與回報 `ok:true`、`/stolen` 收到 2 次請求 → `ok:false`、0 次請求 |
| SF-4 | 解碼後的 host 自由文字被放進 `Finding.detail` | 擴充功能端 Confirmed；Dashboard 如何呈現 Unverified | 新增 `hostLabel()`：不像主機名稱的字串，一律換成固定字樣；偵測結果不變 | detail 含 `ignore analyst` → 被省略 |
| SF-5 | 網頁可以偽造 Privacy Shield 的點擊和事件 | Confirmed | 檢查 `isTrusted`；SW 驗證 schema；`site` 改由 sender 推導；每個分頁 10 分鐘最多 10 筆；停用時拒絕 | 合成點擊產生 1 筆帶 token 的事件 → 0 筆 |
| SF-6 | 304 分支用到舊的 `intelBlock`，可能重新裝回封鎖規則 | Confirmed | `applyBlocking` 改為序列化，並在佇列內讀取目前設定 | 規則數 1 → 0 |

### 測試結果

- Vitest：93/93 通過（修正前有 9 項新測試失敗）。
- Playwright：30/30 通過，包含 `extension.spec`、`lifecycle.spec`、`security.spec`（修正前 `security.spec` 的 7 項全部失敗；第 8 項是真實 Chrome 驗收後新增的貼上偵測測試）。
- `tsc --noEmit` 通過；正式版 build 成功。

### 刻意的行為改變

- 已經存了遠端 `http://` 網址的舊安裝，會停止同步和回報，直到改成 https。

### 剩餘風險

- 已被控制的 renderer 仍可在限流內送出格式合法的假 privacy 事件。限流資料存在記憶體，service worker 重啟就會歸零。
- 警示框不是隔離邊界。Shadow DOM 不論 open 或 closed 都一樣。
- 情資清單仍然沒有數位簽章。
- 其他 `detail` 來源沒有逐一重審。
- options 頁的 UI 路徑沒有寫 E2E 測試。

## 第六輪：2026-11-30（v0.1.0-alpha 發行前驗收）

### 發現：正式版權限設定錯誤，被測試版掩蓋（已修正）

| 項目 | 內容 |
|---|---|
| 類型 | 發行前權限設定錯誤／測試版與正式版不一致 |
| 現象 | 正式版 manifest 把 `declarativeNetRequest` 放在 `optional_permissions`；Chrome 不允許它當選用權限，`chrome.permissions.request` 回「Only permissions specified in the manifest may be requested」。正式版使用者**無法啟用自動封鎖**；設定頁的錯誤處理還會把勾選框重設為關閉，使用者只會以為沒成功 |
| 為什麼測試沒抓到 | 測試版（`dist-test`）把 `declarativeNetRequest` 列為必要權限以便自動化；所有 E2E 都跑測試版，正式版只檢查 manifest「長得像預期」，沒有檢查它在 Chrome 能不能用。另外 E2E 讀的是舊的 `dist/manifest.json`（`test:e2e` 只建置測試版） |
| 修正 | `declarativeNetRequest` 兩版都改為必要權限；移除執行期請求／撤銷權限的程式；功能預設關閉，啟用需設定頁勾選＋確認對話框；關閉時實際移除規則；自動同步、重啟、更新都依目前設定對齊規則（ADR-040 修訂） |
| 防再發 | E2E `test build declares exactly the production permissions`（API 權限必須完全一致，測試版只多本機 fixture 主機權限）；`test:e2e` 先建置兩個版本；新增 11 項封鎖生命週期 E2E（`lifecycle.spec.ts`） |
| 回歸證據 | 擴充功能 `tsc` 通過；Vitest 77 passed；E2E 22 passed（2026-11-30） |
| 權限面影響 | 安裝時多一個 Chrome 權限警告。仍不申請 `<all_urls>`、`history`、`webRequest`、`cookies`、`declarativeNetRequestFeedback` |
| 剩餘風險 | 真實 Chrome 的警告文字、商店審查、真正的商店更新流程未驗證（BROWSER_EXTENSION §3.2 手動步驟） |

### 同輪其他修正

| 問題 | 修正 | 證據 |
|---|---|---|
| Service Worker 每次啟動都重建 12 小時 alarm，下次同步時間一直往後推，可能永遠不觸發 | 只在 alarm 不存在時建立 | E2E 檢查重跑啟動程式後 `scheduledTime` 不變 |
| 下載中斷（JSON 解析失敗）會拋出例外 | 回報「下載中斷或格式錯誤」，保留上一份 | E2E `interrupted intel update…` |
| popup 只看設定值就顯示「已啟用自動封鎖」 | popup 讀實際規則數；設定與規則不一致時顯示警告 | Vitest＋E2E |
| 規則建立失敗時設定頁仍顯示「已儲存」 | 顯示實際狀態與失敗原因 | E2E `rule-creation failure is reported…` |
| Vitest 改寫研究結果 `docs/results/h8_extension_latency.json` | 一般測試寫到 `extension/test-output/`；只有 `npm run exp:h8` 寫研究結果 | 跑完 Vitest 後 `git status` 乾淨 |

## 第五輪：2026-11-29（外部評估與實務防護改善：ADR-040、041）

| 新攻擊面 | 控制 | 證據 | 剩餘風險 |
|---|---|---|---|
| `GET /api/browser/intel-bundle` | 裝置權杖驗證；CORS 只開放給擴充功能來源，只允許 GET／POST 與 `If-None-Match`；回應只有公開情資 | `test_intel_bundle.py`（無權杖 401、未匯入 404、ETag 304） | 外洩的權杖可下載公開清單（資料本身公開，影響低） |
| 擴充功能收到的清單 | sha256＋數量驗證後才套用；只建立 block 規則，限 main_frame／sub_frame；非 ASCII 網域跳過 | `intel.test.ts`（截斷與竄改被拒）、E2E | **沒有數位簽章**：伺服器被入侵可推送假清單造成誤擋（不能讀取頁面或重新導向） |
| 新權限 | `alarms`（必要）、`declarativeNetRequest`（~~選用~~ → 2026-11-30 改為必要，見第六輪）；沒有 feedback 權限、沒有全站主機權限 | E2E manifest 斷言 | 真實 Chrome 安裝警告未手動測試 |
| 單人企業自我確認 | 只限恰好一位擁有者／管理者；3 天冷卻；說明至少 20 字；標記並寫入稽核 | `test_remediation.py` 單人與多管理者測試 | 管理者可先刪除其他管理者再自我確認：需要刪人（有稽核紀錄），且可重新掃描的項目不適用 |
| 接受風險到期 | 讀取時自動重開並寫稽核 | `test_remediation.py` | 沒有背景排程；長期沒人登入時不會有人知道 |
| 簡易模式一鍵建立任務 | 需寫入權限；只處理本租戶、冪等 | `test_simple_mode.py` | — |

## 第四輪：2026-11-29（可用性與安全強化階段，切片 1）

| 項目 | 處理 | 證據 |
|---|---|---|
| CSP nonce（K1） | 見上表 | E2E `security.spec.ts`：每次回應 nonce 不同、`script-src` 不含 `'unsafe-inline'`、HTML 注入的 `<img onerror>` 不會執行且產生 CSP 違規；所有既有 E2E 照常通過（Docker 版抽測 4 項）。**限制**：`'strict-dynamic'` 依設計允許「已信任的腳本以 DOM API 建立的腳本」，測試中已確認並記錄 |
| ReDoS（K9） | 見上表 | Vitest `redos.test.ts`：12 個已知危險樣式全部拒絕並有中文原因、5 個企業常見樣式接受且最壞情況 < 10 ms、20,000 字掃描 < 200 ms |
| 預設秘密（K4） | 見上表 | `test_placeholder_secrets_are_refused`、`test_app_refuses_to_start_with_placeholder` |
| 稽核外部錨定（K6） | 見上表 | `test_external_anchor_detects_full_chain_rewrite`（模擬資料庫管理者改一筆並重算整條鏈：資料庫內檢查仍顯示「通過」，外部錨定判定失敗）、`..._deleted_records`、`test_anchor_cli_round_trip` |
| 租戶隔離自動檢查 | 每張含 `tenant_id` 的表都必須啟用 RLS，否則必須列在豁免清單並寫明理由（目前 4 張：auth_sessions、memberships、mfa_challenges、federation_submissions） | `test_every_tenant_table_has_rls_or_a_documented_exemption`（新增資料表忘記 RLS 時會失敗） |
| 裝置權杖（K7） | 未處理；移到切片 5（以短期綁定碼取代複製長權杖） | — |
