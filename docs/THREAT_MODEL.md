# 威脅模型（THREAT_MODEL）

> 狀態：**v0.2（驗證欄已依實作更新）**｜2026-11-28｜方法：STRIDE（依信任邊界）＋ AI/Agent 特有威脅。每項控制完成後在「驗證」欄填入測試檔名。

## 1. 保護標的

| 資產 | 敏感度 | 說明 |
|---|---|---|
| 租戶資料（Finding、Evidence、資產清單） | 高 | 洩漏等同揭露企業弱點地圖 |
| 受檢內容（訊息、程式碼、Skill、MCP 設定） | 高 | 可能含秘密、個資、內部網址 |
| 憑證與 session | 高 | |
| 稽核紀錄 | 中高 | 完整性比機密性重要 |
| 聯防份額與輪次結果 | 中 | 份額單獨無資訊；總和可能洩漏 |
| 系統設定（外部服務金鑰） | 高 | |

## 2. 攻擊者

A1 外部未認證攻擊者｜A2 其他租戶的合法使用者｜A3 本租戶低權限使用者（viewer）｜A4 受檢內容作者（惡意 Skill／MCP／訊息／程式碼）｜A5 誠實但好奇的聚合節點｜A6 惡意聯防參與者｜A7 被入侵的 AI 供應商或其回應。

## 3. 威脅與控制

| ID | 邊界 | STRIDE/類別 | 威脅 | 控制 | 驗證 |
|---|---|---|---|---|---|
| T1 | Browser↔API | S | 帳密爆破、session 竊取 | argon2id、登入速率限制、HttpOnly+Secure+SameSite cookie、登出即失效 | ✅ test_auth_tenancy: argon2id、速率限制 429、HttpOnly cookie、登出失效 |
| T2 | Browser↔API | T | CSRF | 雙重提交 CSRF token；狀態變更僅 POST/PATCH/DELETE | ✅ test_csrf_required_for_mutation |
| T3 | API | I/E | **跨租戶存取（IDOR）** | 強制 TenantContext；ORM 全域 tenant 條件；跨租戶回 404；P1 加 PostgreSQL RLS | ✅ ORM＋RLS：test_cross_tenant_*、test_rls_blocks_raw_sql_cross_tenant、E2E tenant isolation |
| T4 | API | E | 權限提升（viewer 執行決策） | RBAC 依端點宣告；預設拒絕 | ✅ test_viewer_cannot_*、test_admin_cannot_grant_owner |
| T5 | API | I | 秘密進入日誌 | 結構化日誌遮蔽過濾器；請求 body 不記錄；測試以 canary 秘密檢查日誌 | ✅ test_secrets_never_reach_logs、test_mcp_secret_never_stored |
| T6 | 輸出 | T | 受檢內容造成 XSS | React 預設編碼；禁止 `dangerouslySetInnerHTML`；Markdown 僅以純文字顯示；CSP | 🟨 React 預設編碼、無 dangerouslySetInnerHTML、CSP 標頭；未做自動化 XSS 掃描 |
| T7 | Worker | E | **受檢檔案被執行** | 只解析文字；不安裝依賴、不跑 build；掃描器以子行程、參數陣列（無 shell）執行 | ✅ test_code_scan_requires_authorization_then_runs_and_never_executes（canary 未產生） |
| T8 | Worker | D | 壓縮炸彈、超大檔、超量檔案 | 上傳大小、解壓後總大小、檔案數、壓縮比上限；逾時 | ✅ test_zip_bomb_ratio_rejected、test_zip_too_many_members；掃描逾時以 ToolTimeout 處理（未做長時間逾時整合測試） |
| T9 | Worker | I/T | 路徑穿越、symlink 讀取宿主檔案 | 拒絕絕對路徑、`..`、symlink 成員；解壓至隔離暫存目錄；`O_NOFOLLOW` 等價檢查 | ✅ test_zip_path_traversal_rejected、test_zip_symlink_rejected；工作區不跟隨 symlink |
| T10 | Worker | I | SSRF／連訪可疑 URL | 預設無網路；分析器不發 HTTP；未來 fetch adapter 需 allowlist、私有 IP 阻擋、DNS rebinding 防護 | ✅ test_url 零網路（socket 攔截）；worker 容器位於 internal 網路 |
| T11 | 受檢內容→系統 | 提示注入 | 惡意 Skill/MCP 描述/訊息內含「忽略規則」等指令影響 AI 或系統 | 受檢內容只作資料；規則引擎不受其影響；AI 無工具、輸出 schema 驗證、不觸發動作；人工核准 | ✅ test_prompt_injection_text_does_not_change_rules；LLM 無工具 |
| T12 | 系統→AI | I | 機密外送給模型供應商 | 預設停用 LLM；租戶 opt-in；只送遮蔽結構化欄位；送出內容可稽核 | ✅ LLM 預設停用且本版未整合；送出資料為遮蔽後結構化欄位 |
| T13 | AI→系統 | T | AI 回應捏造證據或建議危險操作 | 回應只能引用既有 Evidence ID；未引用者丟棄；不可執行；UI 標示「AI 產生」 | ✅ test_llm_output_validation_rejects_fabricated_evidence_and_actions |
| T14 | 稽核 | R | 否認操作／竄改稽核紀錄 | append-only（DB 權限禁止 UPDATE/DELETE）；P1 評估雜湊鏈 | ✅ test_audit_log_is_append_only_for_app_role、test_audit_log_written_and_chain_valid；並行寫入可能使鏈分叉（限制） |
| T15 | 供應鏈 | T | 本系統依賴遭污染 | lockfile 鎖版；依賴授權與版本記錄；自身程式碼以本系統掃描（dogfooding） | 🟨 uv.lock / package-lock.json 鎖版；尚未以本系統掃描自身 |
| T16 | 聯防 | I | 聚合節點窺探單一企業輸入 | n-of-n 加法分享、`secrets` 均勻亂數；每節點只收自己的份額 | ✅ test_individual_share_looks_uniform（粗略檢查，非證明） |
| T17 | 聯防 | I | **由總和推論**（少量參與者、差分查詢） | k_min；固定時間窗；每窗一次查詢；文件明載 N−1 串通可推得剩餘輸入 | ⚠️ 限制：k_min 與固定時間窗已實作（test_federation_withheld_below_k_min）；無法消除 |
| T18 | 聯防 | T | 惡意輸入／投毒、環繞攻擊 | 客戶端範圍檢查；聯防結果只作參考訊號（ADR-013）；進階：範圍證明 | ⚠️ 部分：客戶端範圍檢查（test_vector_rejects_instead_of_clipping）、ADR-013 不提升信心；無範圍證明 |
| T19 | 聯防 | T/D | 重放、掉線 | round_id＋參與者 nonce 去重；任一份額缺失則整輪中止，不輸出部分結果 | ✅ test_node_rejects_duplicates_unknown_and_missing；缺份額整輪中止 |
| T20 | 聯防 | S | 冒充參與者或節點 | 每參與者/節點獨立 token（原型）；正式需 mTLS | ⚠️ 原型：共享 bearer token；正式需 mTLS |

## 4. 明確不在範圍內（並在 UI/README 揭露）

- 不保證阻止所有攻擊；非 24/7 監控、非 SIEM/EDR/MDR 替代品。
- 單機三容器只模擬獨立信任域；協調者與各企業 client 雖可分程序執行（ADR-021 修訂），仍在同一主機、共用資料庫與 token。
- 基本加法分享不防惡意參與者、串通、推論攻擊；不具差分隱私。
- LINE 僅處理使用者主動轉傳內容；郵件整合僅規劃（需 OAuth 最小權限）。

## 5. 審查節點

每個垂直切片完成時更新「驗證」欄；P0 完成時進行一次完整複審（可用 `security-threat-model` skill 與 Codex 第二意見獨立審查）。
