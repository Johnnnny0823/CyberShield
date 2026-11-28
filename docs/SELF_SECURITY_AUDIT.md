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
| K1 | 前端 CSP 需要 `'unsafe-inline'`（Next.js 水合腳本） | 若出現 XSS，CSP 無法阻擋內嵌腳本 | React 預設輸出編碼，未使用 `dangerouslySetInnerHTML`。後續導入 nonce |
| K2 | 無多因素驗證、無密碼重設流程 | 帳密外洩即可登入 | 列入未完成清單 |
| K3 | 聯防節點共用 bearer token、無 mTLS | 同主機模擬中可冒充參與者 | 研究原型限制（THREAT_MODEL T20） |
| K4 | `.env` 以明文存放資料庫密碼與權杖 | 主機被入侵即外洩 | 個人原型可接受；正式部署應改用秘密管理服務 |
| K5 | 速率限制存在資料庫、依來源位址 | 分散式來源仍可繞過；反向代理後需正確設定 `--proxy-headers` | 已於 uvicorn 啟用 proxy headers；正式部署需信任代理設定 |
| K6 | 稽核雜湊鏈存在同一資料庫 | 擁有資料庫管理者權限者可重寫整條鏈 | 防的是應用層竄改；更強保證需外部錨定（如定期把鏈尾雜湊存到別處） |
