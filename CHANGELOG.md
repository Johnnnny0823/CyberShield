# CHANGELOG

格式參考 [Keep a Changelog](https://keepachangelog.com/)；版本號依語意化版本（alpha 期間不保證相容）。

## [v0.1.0-alpha] — 2026-11-29 — Research Prototype

第一個標記版本。定位：**個人資安研究原型**（非商業產品），目標是可展示、可理解、可驗證，並誠實揭露限制。本版起暫停新增大型功能。

### 包含的功能（截至 `37507b9`，加上本版的修正）

- **平台**：FastAPI＋SQLAlchemy＋Alembic（migration 0001–0012）、PostgreSQL 17 RLS 租戶隔離、RBAC、CSRF、argon2id、TOTP 兩步驟驗證、邀請／重設連結、雜湊鏈稽核紀錄（外部錨點）。
- **分析**：訊息／URL 靜態分析（繁中＋英文規則、IDN、仿冒網域）、AI Skill 與 MCP 設定稽核、授權原始碼與依賴掃描（worker 容器內 Semgrep、Gitleaks；OSV-Scanner、Trivy 需離線漏洞庫）。
- **決策**：統一 Finding／Evidence、證據導向序位排序、事件關聯與關聯圖、確定性範本說明（外部 LLM 未整合）、引用式應變建議（21 段官方原文、6 件案例、1,550 起臺灣事件時間軸）。
- **改善任務**：完成須經重新掃描或第二人確認（ADR-037）；接受風險到期重開、單人企業 3 天冷卻後自我確認、回歸重開、簡易模式一鍵建立任務（ADR-041）。
- **真實情資**：165 涉詐網域（警政署，ADR-038）；擴充功能同步清單並可選用 declarativeNetRequest 封鎖（ADR-040）。
- **瀏覽器擴充功能**（Chrome MV3，本機載入、未上架）：ScamLens（使用者按下時的頁面分析）、AI Privacy Shield、Web Agent Shield（偵測）、Supply Chain 捷徑、Extension Guardian（唯讀）。
- **聯防研究原型**：3 家合成企業、n-of-n 加法秘密分享、3 個聚合節點（單機模擬）。
- **評估**：評估協定 v2（T1–T4、保留集只用一次、不覆寫）、資料來源登錄、165 開發集、AgentDojo 基準、H2／H4／H5／H6／H8／H9、Security Lab。

### 本版新增／修正（v0.1.0-alpha 發布整理）

- **擴充功能**：`syncIntel` 在網路錯誤時回傳明確訊息而不是拋出例外；401 顯示「裝置權杖無效或已撤銷」；所有更新失敗都保留上一份已驗證的清單與封鎖規則。
- **擴充功能**：使用者在 `chrome://extensions` 撤銷 `declarativeNetRequest` 後，popup 不再顯示「已啟用自動封鎖」，改為警告「目前不會封鎖」（原本會誤導）。
- **測試**：擴充功能 E2E 新增更新失敗情境（網路錯誤、401、404、雜湊不符）；Vitest 新增過期仍封鎖、權限撤銷顯示 2 項；holdout 新增凍結版本檢查 1 項。
- **評估**：保留集評估版本凍結（`docs/HOLDOUT_FREEZE.md`、registry `holdout_freeze`）；`holdout.py` 在規則雜湊與凍結版本不同或工作區有未提交修改時拒絕執行，且不消耗窗口。
- **評估**：凍結版本在乾淨工作區重跑 165 開發集（`20261129T154317Z`），結果與先前紀錄完全相同；修正先前紀錄未標示「工作區有未提交修改」。
- **文件**：區分 (a) 手動、使用者觸發的 DOM 分析與 (b) 選用的已知涉詐網域自動封鎖；校正 README、ARCHITECTURE、RESULTS、ROADMAP、BROWSER_EXTENSION 中過時的狀態與測試數字；新增 `RELEASE_CHECKLIST.md`、`docs/DEMO.md`；FUTURE_RESEARCH 新增五類後續研究總覽；LEARNING_GUIDE 新增 §14（混淆矩陣、資料洩漏、165、AgentDojo、DNR、核心技術索引）。

### 保留的負面結果（不為數字調整規則）

- 165 涉詐網域（只看網域，開發集）：主要判定召回 **0.38% → 0.10%**（ADR-039 修正誤報後）。
- AgentDojo：整體 **24.0%**、important_instructions **8.1%**、正常欄位誤報 0／527。
- H2 組合條件沒有優於只用文字規則（同作者合成資料）。

### 已知限制（摘要，完整見 README）

- 真實 Chrome 的選用權限對話框、撤銷後規則是否清除、12 小時自動同步：**未測**。
- 情資清單沒有數位簽章。
- 沒有真人使用者測試（`USER_TEST_PLAN.md` 未實測）。
- 聯防是單機模擬；不具差分隱私；不防惡意參與者。
- 外部 LLM 未整合。
- 165 保留集（115 年 11 月起）尚未公布、尚未評估。
