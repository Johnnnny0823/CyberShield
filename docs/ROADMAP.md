# 開發路線圖（ROADMAP）

> 2026-11-28｜依 GOAL §9：P0 → P1 → P2。每個切片 = 資料模型 + API + UI + 測試 + 文件，先能運作再擴充。各切片驗收條件見 `ACCEPTANCE.md`。
> 狀態：⬜ 未開始｜🟦 進行中｜✅ 完成（需有測試證據，記錄於 PROGRESS.md）
> 2026-11-28 更新：S0–S13 已完成可測試版本；各切片的**部分未完成項**列於下方「切片內未完成」。

## P0 — 可運作的 Phase 1 垂直切片

| 切片 | 內容 | 依賴 | 狀態 |
|---|---|---|---|
| S0 基礎設施 | monorepo 骨架、compose（PostgreSQL）、FastAPI `/healthz`、Next.js 首頁、Alembic、lint/format（ruff、eslint）、測試框架（pytest、Playwright）、`make`/腳本、README 啟動說明 | — | ✅ |
| S1 租戶・認證・資產 | Tenant/User/Membership/Asset/AuditLog；登入登出、CSRF、RBAC；資產 CRUD 與授權紀錄；demo seed；UI 登入頁與資產頁 | S0 | ✅ |
| S2 訊息/URL 安全 + 證據核心 | 統一 Finding/Evidence/Decision schema；URL 解析與特徵、急迫性/帳密索取/品牌網域不一致規則（繁中＋英文）；FixtureIntelAdapter；結果頁與 Finding 詳細頁；人工決策（核准/拒絕/待確認）；合成釣魚 fixture v0 | S1 | ✅ |
| S3 Skill 靜態稽核 | 上傳 SKILL.md 或 zip；安全解壓（ADR-015）；規則：提示注入語句、敏感路徑存取、外傳指令、`curl\|sh`、混淆/base64 執行、未鎖版依賴；同一 Skill 版本差異比較；合成安全/不安全 Skill fixture | S2 | ✅ |
| S4 MCP 靜態稽核 | 匯入 MCP 設定 JSON（輸入即遮蔽）與工具描述；規則：未鎖版 `npx -y`、過寬檔案系統根目錄、明文秘密、非 HTTPS 遠端、具寫入/執行能力（推論標記）、工具描述投毒；事實/推論分欄 | S2 | ✅ |
| S5 程式碼掃描 | ScanJob 佇列與 worker；SARIF/JSON 匯入；Gitleaks、Semgrep、OSV-Scanner、Trivy adapter（可用性偵測→`unavailable`）；秘密遮蔽；逾時；worker 容器隔離；自有合成弱點專案 fixture | S2 | ✅ |
| S6 P0 收尾 | 總覽 Dashboard（待處理風險、優先序、狀態、決策紀錄）、事件與稽核頁、設定頁、空狀態/錯誤/載入/資料來源標示、保留與刪除政策、威脅模型複審、README 完整化、P0 E2E 全流程 | S1–S5 | ✅ |

## P1 — Phase 2 證據導向決策引擎

| 切片 | 內容 | 狀態 |
|---|---|---|
| S7 多因子序位排序 | ADR-011 完整規則、排序理由展開、需確認佇列；KEV/EPSS 類資料以 fixture adapter 接入（標示） | ✅ |
| S8 候選事件關聯與關聯圖 | 依時間窗、資產、帳號、指標、權限建立候選 Event 與 GraphEdge；事實/推論/未知分欄 | ✅ |
| S9 AI 解釋層 | TemplateProvider 完整化；LLMProvider（opt-in、遮蔽、schema 驗證、Evidence 引用檢查）；提示注入安全測試 | ✅ |
| S10 安全強化 | PostgreSQL RLS、稽核雜湊鏈評估、依賴掃描 dogfooding、CSP | ✅ |

## P2 — Phase 3 隱私保護聯防研究原型

| 切片 | 內容 | 狀態 |
|---|---|---|
| S11 秘密分享函式庫 | share/reconstruct、逐份相加同態、邊界與隨機測試（H5 正確性） | ✅ |
| S12 聚合服務 | 3 個 aggregator + reconstructor（compose profile）、輪次管理、k_min、中止處理、重放去重；明文對照組 | ✅ |
| S13 聯防實驗 | 合成多企業威脅情境產生器；H5 效能（CPU、記憶體、通訊量、延遲）與 H6（MTTD、F1、誤報）實驗；RESULTS 紀錄 | ✅ |

## 切片內未完成（誠實列出）

- S2：真實威脅情資 adapter 未實作（只有 fixture）。
- S5：OSV-Scanner/Trivy 需離線漏洞庫才可用；未提供漏洞庫下載/更新流程。
- S9：外部 LLM 未整合（ADR-020）。
- S10：稽核雜湊鏈並行寫入可能分叉；CSP 仍需 'unsafe-inline'（未導入 nonce）。
- S12：無 mTLS、無每方身分、無掉線容錯。
- S13：H6 為假設參數下的模擬；未做跨主機網路量測。

## 橫向工作（隨切片推進）

- **L1 文獻查證**：完成 `LITERATURE.md` 待查項目（作者、DOI、全文可得性）。建議在 S2 前完成 R1、R5、R6、R8、R12。
- **L2 評估資料集**：H2（釣魚）、H4（Skill/MCP）合成資料集與資料卡，S3/S4 完成後執行首次評估。
- **L3 文件同步**：每切片更新 PROGRESS、FEATURE_TRACEABILITY、THREAT_MODEL 驗證欄。

## 不做（目前範圍外）

真實 Gmail/Outlook 讀取、LINE Bot 監聽、URL 實際連訪/沙箱引爆、自動封鎖或修改正式程式、Neo4j/Wazuh/MISP 整合、APT 偵測宣稱。上述若要加入須另立 ADR 與授權確認。
