# UI/UX 審查與局部修正（Impeccable audit，2026-12-14）

分支 `refactor/vite-frontend`（GOAL V2.1 Phase 1）。延續 [2026-11-30 審查](UI_UX_REVIEW_2026-11-30.md)，先稽核再逐頁修正。範圍是局部修正：**不改品牌、版面結構與簡易／專業雙模式，不重新設計，不加動畫**；不改 API、權限、CSRF、CSP、RLS、稽核或 HOLDOUT_FREEZE。

## 1. 方法

- **環境**：隔離的 `cybershield_e2e` 資料庫（`backend/scripts/e2e_server.py`，每次重建）＋`vite build`＋`vite preview`，示範企業 A（合成資料）。不是 Docker 正式堆疊。
- **量測**：17 個畫面 × 3 種寬度（1440、768、390）＝ 51 次。每次都跑 axe-core（WCAG 2.0／2.1／2.2 A、AA 與 best-practice）、檢查整頁水平溢出、列出小於 24×24 px 的可點擊元素，並截整頁圖。
- **涵蓋的狀態**：登入、總覽（簡易／專業）、9 個列表頁、發現事項明細、找不到資料、未知路由、**載入中**（攔截 API 延遲 4 秒）、**API 錯誤**（攔截 API 回 500）。
- **限制**：axe 只能抓到可自動判定的問題；沒有做螢幕閱讀器實測、鍵盤全流程實測或真人使用者測試。空資料狀態（新企業）本輪未截圖。Impeccable 的 detector 執行檔未安裝，第 5 項（Implementation Integrity）以人工檢視程式與截圖判斷。

## 2. 分數（Impeccable audit 五個面向，0–4）

| 面向 | 修正前 | 修正後 | 主要依據 |
|---|---|---|---|
| 無障礙 | 2 | 3 | 修正前每個畫面都有 `region`，18 次 `color-contrast`，登入頁缺 `<main>`；修正後 axe 0。仍未做螢幕閱讀器實測，部分核取方塊只有 13 px |
| 效能 | 3 | 3 | 單一 JS bundle（gzip 115.6 KB）；DOMContentLoaded 比 Next.js 慢約 10 ms（ADR-046） |
| 主題與色票 | 2 | 2 | 有 CSS 變數，但許多徽章色直接寫死；沒有深色模式（不是需求） |
| 響應式 | 3 | 3 | 三種寬度都沒有整頁水平溢出；手機篩選器過長（已修） |
| 實作一致性 | 3 | 3 | 元件與狀態元件（`Loading`、`ErrorBox`、`Empty`）一致；證據列的徽章被拉寬（已修） |
| **合計** | **13／20** | **14／20** | Acceptable → Good |

## 3. 發現與處理

| # | 等級 | 問題 | 位置 | 處理 |
|---|---|---|---|---|
| 1 | P1 | 風險徽章對比不足：橘色（中、待確認、推論）3.4:1、綠色（真實資料、已驗證）4.15–4.27:1，低於 WCAG AA 4.5:1。風險提醒正是要讓人看清楚的地方 | `globals.css` `--med`、`--ok` | **已修**：`--med` #b9770e → #8a5a00，`--ok` #1e8449 → #17693a。色相不變，只加深 |
| 2 | P1 | 頂部列（企業名稱、使用者、2FA 提示）不在任何 landmark 內，每頁都有 axe `region`；登入頁沒有 `<main>` | `AppShell.tsx`、`login/page.tsx` | **已修**：頂部列與 2FA 提示包進 `<header>`；登入頁外層改成 `<main>` |
| 3 | P1 | API 錯誤直接顯示伺服器原文（例：「發生錯誤：internal」），使用者不知道該怎麼辦；網路中斷時顯示瀏覽器英文訊息 | `lib/api.ts` | **已修**：5xx 顯示「伺服器暫時無法處理這個要求（500），請稍後按『重試』；持續發生時請聯絡系統管理者」；連線失敗顯示中文說明。4xx 仍顯示後端的中文說明。不透露伺服器內部細節 |
| 4 | P2 | 證據列中「推論」「示範資料」徽章被拉寬到 160 px，編號也佔 160 px，證據位置被擠到中間 | `.row > *` 規則 | **已修**：`.row` 內的徽章與證據列項目維持原本寬度 |
| 5 | P2 | 簡易模式每張風險卡都有藍色實心主按鈕，加上頁首「檢查可疑訊息」，一屏 4 個同等強度的主要動作（2026-11-30 審查 P2-7） | `SimpleDashboard.tsx` | **已修**：卡片按鈕改外框樣式，頁首保留唯一主要按鈕 |
| 6 | P2 | 手機版發現事項的 4 個篩選器各佔一整列，要滑過一整屏才看到第一筆 | `findings/page.tsx` | **已修**：720 px 以下每列 2 個 |
| 7 | P2 | 重試按鈕是實心主按鈕，與錯誤訊息搶注意力 | `ui.tsx` `ErrorBox` | **已修**：改外框樣式 |
| 8 | P2 | 程式碼掃描、知識庫頁的核取方塊 13×13 px（WCAG 2.5.8 有標籤可點時屬例外，但手機上仍難點） | `scans`、`knowledge` | 未修（需調整表單樣式，留待下一輪） |
| 9 | P2 | 側邊欄 15 項未分組；事件關聯圖不可讀（2026-11-30 P2-4、P2-5） | `AppShell.tsx`、`Graph.tsx` | 未修（屬版面調整，需使用者測試支持） |
| 10 | P3 | 載入中只有轉圈＋「載入中…」，沒有骨架；但有 `role="status"`，不會跳版 | `ui.tsx` `Loading` | 保留：已足夠，加骨架屏屬視覺擴充 |
| 11 | P3 | 色票大量寫死在 CSS，沒有完整的設計 token | `globals.css` | 未修 |

另外發現一個與 UI 無關的問題：分支上 `oxfmt --check .` 原本就有 1 個檔案不符格式（見 ADR-046 勘誤），已在同一個 commit 修正。

## 4. 量測結果（修正前 → 修正後，各 51 次）

| 項目 | 修正前 | 修正後 |
|---|---|---|
| axe `region` | 51 | 0 |
| axe `color-contrast` | 18 | 0 |
| axe `landmark-one-main` | 3（登入頁） | 0 |
| 整頁水平溢出 | 0 | 0 |
| 前端 E2E | — | 20 passed |
| `tsc`、`oxlint --deny-warnings`、ESLint、`oxfmt --check` | `oxfmt --check` 失敗 1 檔 | 全部通過 |

## 5. 前後對照

| 項目 | 圖（左：修正前，右：修正後） |
|---|---|
| 簡易模式總覽（主要動作） | ![簡易模式](screenshots/uiux-2026-12-14/dashboard-simple-before-after.png) |
| API 錯誤狀態 | ![錯誤狀態](screenshots/uiux-2026-12-14/error-state-before-after.png) |
| 證據列（上：修正前，下：修正後） | ![證據列](screenshots/uiux-2026-12-14/evidence-before-after.png) |
| 手機版篩選器 | ![手機篩選器](screenshots/uiux-2026-12-14/filters-mobile-before-after.png) |

完整的 102 張截圖與 axe 原始結果（`results.json`）保存在本機工作區，不放進 repo。

## 6. 未做的事

- 沒有真人使用者測試；以上改善是否真的讓非資安人員更容易理解，**沒有證據**（[USER_TEST_PLAN](USER_TEST_PLAN.md)）。
- 沒有螢幕閱讀器（NVDA／VoiceOver）實測。
- README 的畫面截圖仍是 v0.1.3-alpha（Next.js）版本；遷移後 12 張截圖中 8 張逐像素相同（ADR-046），本輪的局部修正影響色彩與按鈕樣式，尚未重新拍攝 README 截圖。
- 擴充功能 popup 的寬度與 `<h1>`（2026-11-30 §6.2）未處理。
