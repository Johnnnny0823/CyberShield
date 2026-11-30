# Dual Mode UX Design Roadmap（全站簡易／專業雙模式）

> 狀態：**Planned／Future Research，只是設計規劃，尚未實作。** 目前只有 Dashboard 總覽頁有簡易模式，切換鈕也只在總覽頁顯示（2026-11-30 修正，見 `PRODUCT_USABILITY_REVIEW.md` §2）。
> 對應 `ROADMAP.md` D13。本文件內的頁面設計、架構與評估指標都是候選方案，**沒有實作，也沒有經過真人驗證**。

## 專案定位

**One Security Platform, Two Levels of Understanding.**

以 Cybersecurity Democratization（資安普及化）為核心，建立全站 Guided Mode（簡易模式）與 Expert Mode（專業模式），降低非資安背景中小企業使用安全管理工具的門檻。

## 目前狀態（2026-11-30）

| 項目 | 現況 |
|---|---|
| 總覽（`/`） | 簡易模式已實作：依規則家族分 7 類＋其他，回答「為什麼重要／該怎麼做／怎麼確認改善成功」，一鍵建立改善任務（ADR-041）。內容是固定範本（`backend/app/plain.py`），不是生成內容 |
| 模式記憶 | 瀏覽器 localStorage `cs_view_mode`；預設分析人員為專業、其他角色為簡易；後端不儲存 |
| 其他頁面 | 只有技術畫面；不顯示切換鈕 |
| 真人測試 | 沒有。測試計畫見 `USER_TEST_PLAN.md`（未實測） |

## 一、核心設計原則

- 簡易模式以問題理解、行動引導、改善與驗證為主。
- 專業模式以技術證據、規則、分類、分析與進階操作為主。
- 兩種模式共用同一資料來源、後端 API、風險引擎及安全控制。
- **View Mode 不等於 Role、Permission 或 Security Level。** 切到專業模式不會多出權限；簡易模式也不會隱藏使用者有權執行的安全確認。
- 採用 Progressive Disclosure：簡易模式可以展開查看必要的技術細節（證據、規則代碼、驗證條件）。
- 不將未知、未偵測、未驗證或掃描器不可用描述為安全。現有原則「未命中不代表安全」（ADR-038）在兩種模式都適用。
- 不因資訊呈現簡化而省略安全限制與授權確認。

## 二、未來頁面範圍

「現有頁面」欄是目前對應的路由；沒有路由的項目功能本身尚未實作。

| # | 頁面 | 簡易模式（Guided） | 專業模式（Expert） | 現有頁面 | 功能狀態 |
|---|---|---|---|---|---|
| 1 | Dashboard | 白話風險摘要 | 風險統計與排序 | `/` | **兩種模式皆已實作** |
| 2 | Findings | 四問題說明 | 完整 Finding Evidence | `/findings` | 專業畫面已實作；簡易 Planned |
| 3 | Finding Detail | 改善建議 | 規則代碼、技術證據與驗證條件 | `/findings/[id]` | 專業畫面已實作；簡易 Planned |
| 4 | Scanner | Guided Scan Wizard | Scanner Configuration | `/scans` | 上傳掃描已實作；精靈 Planned |
| 5 | Tasks | 改善步驟 | 修補狀態、證據與驗證紀錄 | `/tasks` | 專業畫面已實作；簡易 Planned |
| 6 | Events | 白話事件時間軸 | 結構化事件資料 | `/events` | 專業畫面已實作；簡易 Planned |
| 7 | Threat Intelligence | 安全提醒 | 情資來源、版本與完整性 | `/settings`（165 情資狀態） | 狀態顯示已實作；獨立頁面與簡易 Planned；情資簽章 Planned（ROADMAP A10） |
| 8 | AI Security | 敏感資料與 AI 工具提醒 | PII、MCP、Skill、Prompt Injection 技術分析 | `/audit/skill`、`/audit/mcp`、擴充功能 | 靜態稽核已實作；簡易 Planned |
| 9 | Incident Intelligence | 應變引導 | 事件證據、檢索與來源引用 | `/knowledge`、發現事項應變建議 | 引用式已實作；生成式 Future Research（C 主題） |
| 10 | Collaborative Defense | 共同威脅趨勢 | 安全聚合協定與隱私假設 | `/federation` | 單機多容器模擬（Experimental）；簡易 Planned |
| 11 | Reports | 企業經營摘要 | 技術稽核報告 | 無 | 報告匯出 Planned（ROADMAP D10） |
| 12 | Settings | 引導式設定 | 進階系統管理 | `/settings` | 專業畫面已實作；引導式 Planned |

未實作的功能一律標示 Planned 或 Future Research，不宣稱已完成。

## 三、AI Privacy Shield UX

介面上必須明確區分兩件事，兩者是不同功能、不同同意範圍：

1. **本機檢查與提醒**：在支援的 AI 網站，於本機偵測輸入框中的敏感資料並提醒或遮罩；輸入內容不離開瀏覽器。
2. **事件統計回報**：只把事件類別（`PRIV-*` 規則）與次數回報到企業 Dashboard，不含輸入文字（`BROWSER_EXTENSION.md` §3、§4 B2）。

兩種模式都要清楚揭露：本機處理、資料傳輸內容、裝置綁定、網站權限、支援範圍與已知限制（保護不到的管道：上傳檔案、截圖／拖放、桌面或手機 App、其他瀏覽器、不支援的 AI 網站；網站改版可能失效）。現有擴充功能已在啟用前顯示同意說明與保護範圍，未來設計不得弱化這些揭露。

## 四、候選前端架構

- 沿用既有 Next.js、TypeScript、`AppShell` 與 `cs_view_mode`。
- 評估全站 `ViewModeProvider`（目前的 `ModeContext` 只有總覽使用）；切換鈕只在有簡易畫面的頁面顯示，避免再次出現「切了沒反應」。
- Shared Components、Shared Domain Models、Shared API Client：兩種模式讀同一份 API 回應。
- Guided Views／Expert Views：只負責呈現。
- Evidence Disclosure Components：在簡易模式中展開技術證據。
- Responsive Design：桌機與手機一致（沿用現有截圖檢查流程）。
- 無障礙目標：WCAG 2.2 AA（目標，尚未稽核）。

**兩種模式不應複製安全及商業邏輯**；判斷、權限、狀態轉換都留在後端。

## 五、安全不變量

無論使用哪一種模式，下列控制都必須一致：

Authentication、Authorization、RBAC、RLS、Tenant Isolation、Data Minimization、Audit Logging、Risk Classification、Remediation Verification（ADR-037、ADR-041）、Privacy Consent、Scanner Isolation、Untrusted Content Handling。

- 切換模式不得造成重複掃描、重複事件回報、狀態異動或權限提升。切換只改前端呈現，不呼叫任何寫入 API。
- 維持 v0.1.2-alpha 建立的擴充功能安全修補與信任邊界（`SECURITY_FINDINGS.md` SF-1～SF-6）。
- 候選驗收方式：每個加入簡易模式的頁面，都要有測試證明兩種模式呼叫相同 API、切換本身不送出寫入請求，且權限不足時兩種模式都被拒絕。

## 六、UX 研究方向

研究 Progressive Disclosure、Action-oriented Security Interface 與 Usable Security 對非資安背景使用者的影響（`FUTURE_RESEARCH.md` §8）。

候選評估指標（**全部是候選，不是已驗證成果**）：

- Task Completion Rate
- Security Decision Accuracy
- Time on Task
- User Error Rate
- System Usability Scale（SUS）
- Cognitive Load
- Security Control Consistency（兩種模式下的安全控制是否一致；可用自動化測試量測）

未來真人研究應考量研究倫理（知情同意、個資）、樣本數、使用者背景、任務順序與學習效應（例如兩種模式採受試者間設計或平衡順序）。延續 `USER_TEST_PLAN.md` 的做法：不以 AI 模擬使用者取代真人。

## 七、開發優先順序（候選）

| 階段 | 範圍 |
|---|---|
| Phase 0 | 共同設計規範（用語、四問題範本、證據展開元件、切換鈕顯示規則） |
| Phase 1 | Findings、Finding Detail、Tasks |
| Phase 2 | Scanner、Events、Threat Intelligence |
| Phase 3 | AI Security、Incident Intelligence |
| Phase 4 | Collaborative Defense、Reports、Settings |
| Phase 5 | 真實使用者測試與實證研究 |

建議先完成 `USER_TEST_PLAN.md` 第一輪（ROADMAP H8），再依結果決定 Phase 1 的白話範圍。

## 八、與其他文件的關係

- `ROADMAP.md` D13：本規劃的摘要與狀態。
- `PRODUCT_USABILITY_REVIEW.md` §2：總覽簡易模式的實作、測試與 2026-11-30 切換鈕修正。
- `DECISIONS.md` ADR-037、ADR-038、ADR-041：改善驗證、情資「未命中不代表安全」、簡易模式建立任務；全站雙模式實作前需另立 ADR。
- `SELF_SECURITY_AUDIT.md`、`SECURITY_FINDINGS.md`：安全不變量的依據。
- `FUTURE_RESEARCH.md` §8：Usable Security 候選研究方向。
