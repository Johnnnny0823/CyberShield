# CyberShield AI

[![CI](https://github.com/Johnnnny0823/CyberShield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Johnnnny0823/CyberShield/actions/workflows/ci.yml)

**中小企業的證據導向資安風險管理平台**｜Evidence-grounded Security Risk Management for SMEs｜研究原型・作品集

> **本分支狀態**：`integration/exposure-vite`（Draft PR #5，GOAL V3.0 Experimental Alpha 候選，等待獨立審查）。內容為 React＋Vite＋nginx 前端遷移與 Exposure Advisor 報告匯入；已推送並由 PR 的 GitHub Actions CI 驗證，**尚未合併到 `main`、未發布、沒有新的 tag**；`main` 仍為 Next.js，且功能凍結中。下文標示「分支」的內容只存在於此未合併分支。

**目錄**：[1 專案概述](#1-專案概述project-overview)｜[2 問題陳述](#2-問題陳述problem-statement)｜[3 使命與社會影響](#3-使命與社會影響mission--social-impact)｜[4 功能](#4-功能features)｜[5 畫面與展示](#5-畫面與展示screenshots--demo)｜[6 系統架構](#6-系統架構system-architecture)｜[7 技術組成](#7-技術組成technology-stack)｜[8 證據導向評估](#8-證據導向評估evidence-based-evaluation)｜[9 安全與隱私](#9-安全與隱私security--privacy)｜[10 未來工作](#10-未來工作future-work)｜[11 安裝](#11-安裝installation)｜[12 開發與測試](#12-開發與測試development--testing)｜[13 已知限制](#13-已知限制limitations)｜[14 授權](#14-授權license)

## 1. 專案概述（Project Overview）

面向中小企業的主動式資安風險管理與決策支援平台，定位為**個人長期研究原型與作品集**（非商業產品）。核心理念是**資安普及化（Cybersecurity Democratization）**。

系統整合釣魚訊息／URL 靜態分析、AI Skill 與 MCP 設定稽核、授權原始碼與依賴掃描，將**可驗證的證據**轉為依資產脈絡排序的處置建議，並保留人工審核與完整稽核紀錄。另含一個以加法秘密分享實作、**在單機模擬**的跨企業威脅統計原型。

**要解決的問題**：中小企業沒有專職資安人員，也看不懂工具輸出。CyberShield AI 把分析結果整理成一條非資安專業人員也看得懂的流程，而且每一步都留下證據與稽核紀錄。

**設計原則**（詳見 [ARCHITECTURE §1](docs/ARCHITECTURE.md)）：

- **確定性優先**：規則、靜態分析與威脅情資產生發現事項；AI 只負責解釋，不做判斷。
- **證據可追溯**：每個發現事項都連到證據（來源、工具版本、SHA-256、遮蔽後摘錄）。
- **未知 ≠ 安全**：缺少證據或工具不可用時，顯示「待確認／無法確認」，不顯示「安全」。
- **預設不外連、不執行**：不訪問可疑網址、不執行受檢檔案；外部服務由管理者明確設定。
- **誠實標示**：示範、合成、模擬與實驗資料一律標示；負面結果公開（見[已知限制](#13-已知限制limitations)）。

> **定位與限制**：本系統用來降低日常資安維運負擔，**不保證安全，也不取代資安專家**、SOC/MDR 或 24 小時監控。所有分析皆為靜態分析，未偵測到風險不代表安全。AI 只依結構化證據產生說明，不會自動執行任何處置。研究成效請以 [docs/RESULTS.md](docs/RESULTS.md) 為準（多數為模擬或尚未驗證）。

## 2. 問題陳述（Problem Statement）

資安不應該只是具備充足預算與專業團隊的大型企業才能享有的能力。以下三份調查的國家、產業與定義都不同，各自說明一個面向，彼此不能直接比較或平均。

- **專責人力少**：Analysys Mason 2025 年第一季調查德國、新加坡、英國與美國的中小企業。員工 0–99 人的受訪企業中，只有 15% 表示組織內有專責資安專家 <sup>[1]</sup>。
- **由資訊人員兼任**：資策會 MIC《2025 年臺灣 IT Spending 調查－製造業》指出，受訪製造業者中，72.1% 由資訊人員兼任資安工作，20% 設有專責資安人員 <sup>[2]</sup>。
- **基礎能力缺口**：英國政府 2026 年資安勞動市場研究指出，57% 的英國企業有基礎資安技術能力缺口（2025 年報告為 49%）；在沒有把事件應變委外的企業中，47% 的資安負責人沒有信心處理資安事件或攻擊 <sup>[3]</sup>。

這些調查顯示，企業除了需要資安工具，也面臨人力、專業知識與日常管理能力的挑戰。

CyberShield AI 因此以 Cybersecurity Democratization（資安普及化）為核心理念，探索如何透過證據導向分析、風險排序、白話解釋、應變知識庫與改善驗證機制，協助缺乏專責資安團隊的中小企業，建立更容易理解、操作且可追溯的資安管理流程。

這些調查說明的是問題背景，**不代表已證明 CyberShield 有效**。本系統定位為資安決策支援的研究原型，不取代專業資安團隊、SOC 或 MDR 服務；實際使用效益、成本效益與風險降低程度，仍需後續研究驗證。

**資料來源與限制**

1. Matt Small, Analysys Mason, *SMB cyber-security challenges and solutions*, March 2025.
   - 公開全文：[Check Point](https://www.checkpoint.com/resources/items/report-analysys-mason-smb-cyber-security-challenges-solutions)（[替代入口](https://www.checkpoint.com/resources/white-paper-11b9/report-analysys-mason-smb-cyber-security-challenges-solutions)）。
   - 數字位置：報告第 3 頁、Figure 3（第 4 頁）、註腳 6。
   - 研究由 Check Point 委託。
   - 1,215 名 IT 決策人員是整體樣本數，不是 0–99 人子群的樣本數。
   - 題目是「IT 團隊內有專責資安專家」。報告自己也說受訪者對「資安專家」的定義可能較寬，實際比例可能更低。
   - 沒有專責人員不代表沒有委外資安服務；結果也不代表全球所有中小企業。
2. 朱師右、劉佳苹，資策會產業情報研究所（MIC），《2025年臺灣IT Spending 調查-製造業》。
   - 公開內容簡介（同一出版品）：[ITIS](https://www.itis.org.tw/book/BookDetail.aspx?book_type=2&ctgy_idno=1&pk_id=168)、[HyRead 電子書](https://ebook.hyread.com.tw/bookDetail.jsp?id=511101)、[PChome（替代連結）](https://24h.pchome.com.tw/books/prod/DJBR42-D900KC42Q)。數字在「資安人力與資安投資現況」段落。
   - 調查方式：MIC 於 2024 年底對臺灣 201 家製造業者做初級資料調查。簡介中「雇用 100 人以上」的條件只用於 IT 投資市場規模推估，不是整份調查的抽樣條件。
   - 依據是公開出版品摘要，不是完整付費報告；資安人力題目的有效樣本數、詳細抽樣方法與報告頁碼尚未確認。
   - 範圍是受訪製造業者，不能推廣到全部臺灣中小企業或科技公司。
3. UK Department for Science, Innovation and Technology, [*Cyber security skills in the UK labour market 2026*](https://www.gov.uk/government/publications/cyber-security-skills-in-the-uk-labour-market-2026/cyber-security-skills-in-the-uk-labour-market-2026)。
   - 數字位置：Skills gaps、Chapter 6。47% 見 Figure 6.4，樣本基礎是 646 家沒有把事件應變職能委外的企業，不是全部受訪企業。
   - 「技能缺口」指企業內負責資安的人員缺乏特定能力，不等於企業沒有聘請資安團隊。

## 3. 使命與社會影響（Mission & Social Impact）

中小企業常常沒有專職資安人員、技術能力或預算。CyberShield AI 想把資安管理串成一條**非資安專業人員也看得懂**的流程：

**風險發現 → 證據分析 → 風險排序 → 應變建議 → 改善處置 → 重新驗證 → 隱私保護型協同防禦**

目前它是個人長期 Side Project、研究原型與資訊安全研究所申請作品集；希望進入研究所後，結合指導教授與實驗室資源繼續深化。未來方向見下方 [Future Roadmap](#10-未來工作future-work) 與 [Potential Research Directions](#候選研究方向potential-research-directions)。

**社會影響的現況（誠實說明）**：目前**沒有**任何真實企業部署、真人使用者測試或風險降低的量測，因此本專案的社會影響是**目標，不是已證明的成果**。能說的只有：程式與文件公開、可在單機免費自架、預設不外送資料，以及所有限制與負面結果都公開記錄（見[已知限制](#13-已知限制limitations)）。

## 4. 功能（Features）

依實作狀態分四類（**已完成**＝在 `main` 有程式與自動化測試；**實驗性**＝原型或模擬，或結果為負面；**開發中**＝只在未合併的分支；**規劃中**＝只有規格或構想，沒有可用功能）：

| 狀態 | 功能 |
|---|---|
| ✅ 已完成 | 釣魚訊息／URL 檢查（165 涉詐網域情資）、AI Skill 與 MCP 設定稽核、授權原始碼與依賴掃描、證據導向排序與引用式應變建議、改善任務與驗證、Chrome MV3 擴充功能（本機載入）、事件知識庫、多租戶安全基礎、Dashboard 簡易／專業模式（總覽頁） |
| 🧪 實驗性 | 隱私保護協同防禦（單機多容器模擬）；網址啟發式（開發集召回 0.10%，負面結果）；提示注入偵測（AgentDojo 24.0%）；選用 LLM 說明介面（只有輸出驗證層，未接實際供應商） |
| 🔧 開發中（分支，未合併） | React＋Vite 前端與 nginx 容器、Oxlint／Oxfmt、CI 秘密掃描（`refactor/vite-frontend`）；Exposure Advisor：nmap XML／弱點清單匯入、修補前後比對報告（以瀏覽器列印存成 PDF）（`integration/exposure-vite`、Draft PR #5，**發布 HOLD**：尚無真實廠商報告與真人驗證）；cross-spawn 安全更新（`fix/deps-cross-spawn`） |
| 📝 規劃中 | CyberVerity 新聞主張查核（`feat/cyberverity-prep` 只有資料格式、27 則樣本書目登錄與測試框架，**沒有查核結果**）；公開反詐騙資料集評估（只有候選清單，在分支 `feat/cyberverity-prep` 的 `docs/DATASET_CANDIDATES.md`，未下載）；Gmail／Outlook／LINE 整合、SSO、TLS 正式部署 |

| 功能 | 說明 | 狀態 |
|---|---|---|
| 釣魚訊息／URL 檢查 | 繁中＋英文規則、IDN 同形與仿冒網域；結合 165 涉詐網域情資 | Implemented（網址啟發式召回低，見已知限制） |
| AI Skill 與 MCP 設定稽核 | 提示注入、外傳、遠端執行、秘密外洩、過寬權限 | Implemented |
| 授權原始碼與依賴掃描 | Semgrep、Gitleaks、OSV-Scanner、Trivy，在無法連外的 worker 容器執行 | Implemented（OSV／Trivy 需離線漏洞庫） |
| 證據導向排序與應變建議 | 序位風險排序附理由；建議只引用已查證的官方原文 | Implemented |
| 改善任務與驗證 | 完成必須經重新掃描或第二人確認；接受風險會到期；回歸自動重開 | Implemented |
| 外部曝險改善（報告匯入） | 匯入已取得的弱點清單 CSV 或 nmap XML；只收授權範圍內主機；只有同來源較新的 nmap 報告**明確回報該連接埠為 closed** 才標記「已驗證修補」（filtered、無回應、主機離線、未掃描、缺少掃描時間或掃描未完成都不算，且只代表當次服務不再開放，不代表弱點已修補），弱點清單未再列出只算「待確認」，人工確認另列「人工確認處置（未經掃描驗證）」；改善前後報告（可列印）、外包廠商待回覆清單 | **開發中（Draft PR #5，未合併，發布 HOLD）**：**不執行掃描**；nmap 7.99 實際輸出已在隔離實驗室驗證；Nessus／OpenVAS CSV 欄位只依公開文件對應、未以真實匯出驗證；Greenbone 25 自訂 CSV 不支援（安全拒絕）；未做真人使用者測試 |
| 瀏覽器擴充功能（MV3） | 本機頁面分析、AI Privacy Shield、165 清單本機比對與選用封鎖 | Implemented（本機載入，未上架商店） |
| 事件知識庫 | 1,550 起臺灣資安事件時間軸＋官方原文段落，引用式檢索 | Implemented |
| 多租戶安全基礎 | RBAC、CSRF、CSP（`script-src 'self'`）、PostgreSQL RLS、TOTP、雜湊鏈稽核紀錄 | Implemented |
| 隱私保護協同防禦 | n-of-n 加法秘密分享＋安全聚合 | **Experimental**（單機模擬，非跨企業部署） |

逐項測試狀態見下方[功能狀態](#功能狀態)。

### 沒有 CyberShield AI vs 有 CyberShield AI

![沒有 CyberShield AI vs 有 CyberShield AI：中小企業日常資安工作的對照](docs/demo/without-vs-with.png)

左欄是常見情境的示意，不是調查或量測結果；右欄只列 v0.1.3-alpha 已實作的功能。本系統不保證安全，限制見[已知限制](#13-已知限制limitations)。圖片由 [`docs/demo/tools/without_vs_with.mjs`](docs/demo/tools/without_vs_with.mjs) 產生。

### 功能狀態

| 範圍 | 功能 | 狀態 |
|---|---|---|
| P0 | 租戶隔離（ORM＋PostgreSQL RLS）、RBAC、CSRF、argon2id、雜湊鏈稽核紀錄 | ✅ 已實作並測試 |
| P0 | 企業資產管理與掃描授權紀錄 | ✅ |
| P0 | 釣魚訊息／URL 靜態分析（繁中＋英文規則、IDN 同形、仿冒網域、品牌不符） | ✅ 網址啟發式對真實詐騙網域召回低（見評估協定），主要靠 165 情資 |
| P0 | AI Skill 靜態稽核（安全解壓、提示注入、外傳、遠端執行、版本差異） | ✅ |
| P0 | MCP 設定與工具描述稽核（秘密遮蔽、未鎖版、過寬權限、工具投毒） | ✅ |
| P0 | 授權原始碼／依賴掃描：內建秘密與依賴檢查、Semgrep（自有規則）、Gitleaks、SARIF 匯入 | ✅ worker 容器實跑 |
| P0 | OSV-Scanner、Trivy | ⚠️ 已安裝於 worker，但**未配置離線漏洞庫時顯示 unavailable**（預設不連網） |
| P0 | AI 風險說明 | ✅ 確定性範本；⚠️ **外部 LLM 未整合**（僅有輸出驗證層與測試替身） |
| P0 | 繁中管理 Dashboard 與各功能頁 | ✅ Playwright E2E |
| P1 | 統一 Finding/Evidence schema、序位風險排序與理由、候選事件關聯、關聯圖、人工審核 | ✅ |
| P2 | 3 家合成企業聯防：n-of-n 加法秘密分享、3 個聚合節點（HTTP 容器或行程內）、k_min、中止處理 | ✅ 研究原型（模擬信任域） |
| P2 | 正確性與效能實驗（H5）、早期預警模擬（H6） | ✅ 結果見 RESULTS |
| P3 | 瀏覽器擴充功能（單一 MV3）：ScamLens（使用者按下時的頁面分析）、AI Privacy Shield（本機偵測與遮罩） | ✅ Vitest＋真實 Chromium E2E；**未上架商店** |
| P3 | Web Agent Shield（偵測）、Supply Chain「送到 Scanner」捷徑、Extension Guardian（唯讀） | ✅ 基本版（依 ADR-028、029 縮減） |
| P4 | 事件知識庫：28 段官方原文（法規、NIST、CISA；其中 7 段為外部曝險，2026-12-14 新增，H9 評估使用的是先前的 21 段）、6 件臺灣公開事件（事實＋連結）、1,550 起臺灣資安事件時間軸（ipas-quiz，經營者同意）、引用式應變建議＋同類事件統計 | ✅ 不使用生成模型；H9 評估 |
| P5 | 跨系統整合：瀏覽器事件→決策引擎→知識庫→Dashboard→聯防；Security Lab（三家合成企業） | ✅ 模擬 |
| 強化 | 改善任務：負責人、步驟、期限；**完成必須經重新掃描或第二人確認**，不能勾選（ADR-037） | ✅ |
| 強化 | Dashboard 簡易模式（白話說明：什麼風險、為何重要、怎麼做、怎麼確認）／專業模式 | ✅ 未做使用者實測 |
| 強化 | 真實威脅情資：165 涉詐網域（警政署，每月）；情資過期或未匯入時明確標示「未命中不代表安全」（ADR-038） | ✅ 其他來源已評估未接入 |
| 強化 | 擴充功能同步 165 清單：預設在使用者按下分析時本機比對；使用者在設定頁明確啟用後，由瀏覽器（declarativeNetRequest，必要權限、功能預設關閉）**自動**封鎖清單上的網域（ADR-040） | ✅ 啟用／關閉／重啟／模擬更新／自動同步／同步失敗／過期／規則建立失敗皆有 E2E；真實 Chrome 安裝權限警告**未手動測試** |
| 強化 | 接受風險到期自動重開、單人企業 3 天冷卻後自我確認（標示未經獨立驗證）、已修好問題再出現時重開（ADR-041） | ✅ |
| 強化 | 外部曝險報告匯入（nmap XML、弱點清單 CSV，UTF-8／Big5）、授權範圍預覽與可追溯的重新授權、只認 closed 的複測驗證、改善前後報告、外部廠商負責方；重新掃描不再重複產生已接受風險或誤報的項目（ADR-045） | 🔧 整合測試與 E2E 通過（分支）；127 案例凍結基準測試見 ADR-045 勘誤；⚠️ 未合併、未做真人使用者測試、未以真實廠商報告驗證欄位對應 |
| 強化 | 一鍵安裝腳本、網頁初始化、擴充功能綁定碼；評估協定與時間切分保留集 | ✅ |
| — | Gmail/Outlook 整合、LINE Bot、SSO、外部 LLM、向量檢索、ScamLens 自動頁面內容分析（主動模式；已知涉詐網域的自動封鎖則已實作，見上） | ❌ 未實作（見[未完成清單](#未完成清單)） |

## 5. 畫面與展示（Screenshots & Demo）

### 畫面預覽

以下截圖取自本機 Docker 部署、登入**合成示範租戶**（畫面上的資產與發現事項皆為標示「示範資料／合成資料」的假資料；事件時間軸為公開新聞彙整）。重新產生：`cd frontend; node scripts/capture-screenshots.mjs --readme`（需設定 `CS_DEMO_PASSWORD`；不加 `--readme` 只輸出到 `frontend/test-output/screenshots/` 供檢查）。

| 資安總覽 | 發現事項：證據、排序理由、引用式應變建議 |
|---|---|
| ![資安總覽](docs/screenshots/02-dashboard.png) | ![發現事項與應變建議](docs/screenshots/04-finding-playbook.png) |
| **訊息／URL 檢查** | **事件知識庫：臺灣資安事件時間軸** |
| ![訊息檢查](docs/screenshots/06-message-check.png) | ![事件時間軸](docs/screenshots/05-knowledge-timeline.png) |
| **事件與關聯圖** | **企業聯防（研究原型）** |
| ![事件與關聯](docs/screenshots/07-events-graph.png) | ![企業聯防](docs/screenshots/08-federation.png) |

手機版（響應式網頁，非 PWA，見下方說明；導覽列預設收合，按右上角按鈕展開）：

<p>
<img src="docs/screenshots/09-mobile-dashboard.png" alt="手機版總覽" width="260">
<img src="docs/screenshots/10-mobile-knowledge.png" alt="手機版知識庫" width="260">
<img src="docs/screenshots/11-mobile-menu-open.png" alt="手機版選單展開" width="260">
</p>

### 展示影片

[![CyberShield AI 展示影片（2:50，點擊下載 MP4）](docs/demo/demo-cover.png)](https://github.com/Johnnnny0823/CyberShield/releases/download/v0.1.3-alpha/cybershield-demo.mp4)

**[▶ 觀看完整展示影片（MP4，2 分 50 秒，27.6 MB）](https://github.com/Johnnnny0823/CyberShield/releases/download/v0.1.3-alpha/cybershield-demo.mp4)**｜展示版本 v0.1.3-alpha｜1920×1080、繁中字幕、無旁白｜[GitHub Release](https://github.com/Johnnnny0823/CyberShield/releases/tag/v0.1.3-alpha)｜[字幕檔](docs/demo/subtitles.srt)

![操作預覽：訊息／URL 檢查（8 秒）](docs/demo/demo-preview.gif)

**影片內容**
- 資安總覽的簡易與專業模式。
- 訊息／URL 檢查。
- 程式碼、Skill、MCP 稽核。
- 發現事項的證據、排序理由與引用式建議。
- 改善任務與完成條件。
- Chrome 擴充功能的 165 情資同步與封鎖。
- Incident Intelligence。
- 企業聯防（單機模擬）。
- 能力與研究方向。

**錄製方式**：以 Playwright 操作本機 Docker 中的真實系統與正式版擴充功能，畫面為合成示範資料。需要使用者在真實 Chrome 中點擊或授權的畫面（Privacy Shield 即時提醒、ScamLens 分析此頁）沒有錄製，也不以模擬畫面代替。細節見 [錄製說明](docs/demo/RECORDING_GUIDE.md)。

- **15 分鐘展示流程**：[docs/DEMO.md](docs/DEMO.md)（可重複的啟動步驟、合成釣魚訊息、每步要講的重點）。
- **影片腳本**：[docs/DEMO_VIDEO_SCRIPT.md](docs/DEMO_VIDEO_SCRIPT.md)（分鏡、旁白、錄製前後檢查）。
- 展示一律使用標示「示範資料」的合成企業；不造訪真實詐騙網站。

## 6. 系統架構（System Architecture）

以下七張圖以 draw.io 繪製，給非程式背景的讀者看；每個方塊標示狀態（實線＝已實作、橘色虛線＝實驗性、藍色虛線＝分支開發中、灰色點線＝規劃中）。可編輯原始檔、SVG 與 PNG 見[架構圖索引](docs/diagrams/README.md)。

![系統架構](docs/diagrams/png/07-system-architecture.png)

| 圖 | 說明 |
|---|---|
| [資料流程](docs/diagrams/svg/08-data-flow.svg) | 輸入 → 驗證與遮蔽 → 規則分析 → 發現事項 → 改善任務 → 改善驗證；AI 只產生說明 |
| [安全架構與信任邊界](docs/diagrams/svg/09-security-trust-boundaries.svg) | 四個信任邊界與跨邊界連線上的實際控制 |
| [部署架構](docs/diagrams/svg/10-deployment.svg) | 單機 Docker Compose；CI 只驗證、不部署 |
| [AI 與證據管線](docs/diagrams/svg/11-ai-evidence-pipeline.svg) | 已實作的說明層與規劃中的 CyberVerity 分開 |
| [資料集與評估管線](docs/diagrams/svg/12-dataset-evaluation.svg) | 時間切分、保留集只用一次、研究凍結 |
| [產品路線圖](docs/diagrams/svg/13-product-roadmap.svg) | Phase 0–6 現況與阻礙 |

![資料流程](docs/diagrams/png/08-data-flow.png)

![安全架構與信任邊界](docs/diagrams/png/09-security-trust-boundaries.png)

另有六張以 Archify 產生、偏技術細節的圖：[系統架構](docs/diagrams/svg/01-system-architecture.svg)、[安全架構](docs/diagrams/svg/02-security-architecture.svg)、[瀏覽器擴充功能](docs/diagrams/svg/03-browser-extension-architecture.svg)、[隱私保護協同防禦](docs/diagrams/svg/04-privacy-preserving-collaborative-defense.svg)（實驗性）、[風險管理生命週期](docs/diagrams/svg/05-security-risk-management-lifecycle.svg)、[威脅情資管線](docs/diagrams/svg/06-threat-intelligence-pipeline.svg)。

簡化版（Mermaid，可在 GitHub 直接渲染）：

```mermaid
flowchart LR
  subgraph Client["使用者端"]
    UI["React + Vite 繁中 Dashboard<br/>（響應式網頁）"]
    EXT["Chrome MV3 擴充功能<br/>ScamLens／Privacy Shield／Web Agent Shield"]
  end
  subgraph Server["本機或自架伺服器（Docker Compose）"]
    API["FastAPI API<br/>RBAC・CSRF・稽核雜湊鏈"]
    W["掃描 worker<br/>（internal 網路、無法連外）<br/>Semgrep・Gitleaks・OSV・Trivy"]
    DB[("PostgreSQL 17<br/>RLS 租戶隔離<br/>知識庫：應用角色唯讀")]
    N["聯防聚合節點 A/B/C<br/>（加法秘密分享，單機模擬）"]
  end
  UI -->|session cookie| API
  EXT -->|裝置權杖・只寫入 5 個欄位| API
  API --> DB
  W --> DB
  API --> N
```

- 分析全部為**靜態、規則式、可追溯證據**；AI 說明為確定性範本，外部 LLM 未整合。
- 應變建議只引用已查證來源原文（法規、NIST、CISA），不使用生成模型；找不到來源時明確顯示「無法確認」。
- 詳見 [架構](docs/ARCHITECTURE.md)、[威脅模型](docs/THREAT_MODEL.md)。

### 為什麼是響應式網頁，而不是 PWA

目前**沒有** PWA（無 manifest、無 service worker），這是刻意的選擇（[ADR-032](docs/DECISIONS.md)）：

| 面向 | PWA 帶來的 | 對本系統的影響 |
|---|---|---|
| 離線快取 | service worker 把頁面與 API 回應存在裝置上 | 多租戶的資安資料會殘留在瀏覽器；共用電腦登出後仍可能被讀到；離線看到過期的風險清單反而誤導 |
| 推播通知 | 需經瀏覽器推播服務（如 FCM） | 事件摘要會經第三方服務，違反「預設不外送資料」 |
| 攻擊面 | 常駐的 service worker 腳本 | 一旦被注入會長期存在，增加 CSP 與更新管理負擔 |
| 安裝到主畫面 | 有 | 好處有限：主要使用者是在電腦前的中小企業 IT／管理者，手機版響應式網頁已可使用 |

若之後確實需要「加到主畫面」，只加 manifest 與圖示、**不快取任何 API 回應**，風險最低。

## 7. 技術組成（Technology Stack）

| 層 | 技術 | 備註 |
|---|---|---|
| 前端 | React 19.3、TypeScript 5、Vite 8.4、react-router 8.5；正式環境為 nginx-unprivileged 靜態服務 | 分支；`main` 為 Next.js 16（ADR-042 → ADR-046） |
| 前端品質 | Oxlint 1.98（45 條規則）＋ESLint（只保留 React Hooks／Compiler 規則）、Oxfmt 0.83、Playwright E2E | 分支 |
| 後端 | Python 3.12、FastAPI、SQLAlchemy 2、Alembic、Pydantic Settings、argon2-cffi、uv、ruff | |
| 資料庫 | PostgreSQL 17（Row-Level Security 租戶隔離） | |
| 掃描 | Semgrep、Gitleaks、OSV-Scanner、Trivy，在無法連外的 worker 容器執行 | OSV／Trivy 需離線漏洞庫 |
| 瀏覽器擴充功能 | Chrome Manifest V3、TypeScript、esbuild、Vitest、Playwright | 本機載入，未上架 |
| 部署 | Docker Compose（單機）、非 root、唯讀根目錄、`cap_drop: ALL` | 沒有公開部署 |
| CI | GitHub Actions（lint、型別、測試、依賴稽核、研究凍結檢查；分支另加格式、nginx 標頭、gitleaks） | 分支新增步驟尚未在 GitHub 執行 |
| 文件與圖 | Markdown、Mermaid、Archify 3.3.2、draw.io 32.8 | |

## 8. 證據導向評估（Evidence-Based Evaluation）

> 所有數字都附來源；模擬、合成或負面結果都照實標示。

### 8.1 研究評估結果

| 評估 | 結果 | 限制 |
|---|---|---|
| T1 網域辨識：165 涉詐網域開發集（9.7 萬網域） | 網址啟發式主要判定召回 **0.10%** | 負面結果；主要偵測靠 165 情資本身；保留集（115 年 11 月起）尚未公布、尚未評估，評估版本已凍結 |
| 提示注入：AgentDojo（英文） | 整體 **24.0%**、誤報 0／527；important_instructions 攻擊只有 **8.1%** | 只認得明說句型 |
| H2／H4 合成資料 | 見 [RESULTS](docs/RESULTS.md) | 資料與規則同作者，結果偏樂觀 |
| H5／H6 聯防 | 正確性與效能、早期預警**模擬** | 單機模擬，不是跨組織部署 |
| 真人使用者、真實企業 | **未做** | 測試計畫見 [USER_TEST_PLAN](docs/USER_TEST_PLAN.md) |

協定見 [評估協定](docs/EVALUATION_PROTOCOL.md)、[保留集凍結](docs/HOLDOUT_FREEZE.md)；資料集候選（未下載、未使用）在分支 `feat/cyberverity-prep` 的 `docs/DATASET_CANDIDATES.md`。

### 8.2 前端遷移量測：Next.js vs Vite（分支，ADR-046）

同一台 Windows 電腦、同一份頁面程式，2026-12-14 實測（原始數據在 [工程現代化評估 §7](docs/ENGINEERING_MODERNIZATION.md)）：

| 指標 | Next.js 16（main） | Vite 8 ＋ nginx（分支） |
|---|---|---|
| 正式建置時間（3 次） | 38.7／56.4／57.6 秒 | 2.7／2.4／2.3 秒 |
| 建置產物 | 靜態 JS 742 KB（32 檔）；standalone 29.3 MB | dist 398 KB；JS 378 KB（gzip 115.6 KB） |
| `node_modules` | 427.6 MB／351 套件 | 143.7 MB／306 套件 |
| 前端容器映像 | 86.0 MB | 23.2 MB |
| 容器閒置記憶體 | 140.7–143.7 MiB | 13.6 MiB |
| TTFB（localhost） | 12–23 ms | 5–8 ms |
| **DOMContentLoaded（localhost）** | **42–57 ms** | **57–68 ms（較慢，約 +10 ms）** |
| 傳輸 JS | 141–144 KB／7 檔 | 132 KB／1 檔 |
| Lint 時間 | ESLint 14.5 秒 | Oxlint 0.3–0.4 秒＋ESLint（hooks）7.6–8.0 秒 |

**怎麼解讀**：效益在**建置、部署與資源成本**（建置時間、映像大小、記憶體、依賴數），**不是使用者端效能**。使用者端的 DOMContentLoaded 反而變慢約 10 ms（單一 bundle、未做路由分割）；localhost 量測不代表真實網路。代價：未知路徑的 HTTP 狀態由 404 改為 200（SPA 回退，畫面仍顯示找不到頁面）、nginx 啟動時需能解析 `api` 主機名稱。ADR-042 的原始評估與反向結論完整保留。

### 8.3 工程與資安案例集

**[工程與資安問題案例集（CASEBOOK）](docs/CASEBOOK.md)** 整理開發期間真實發生的 52 個問題，每個案例都有以下欄位：

- 怎麼發現
- 根因
- 修補或決策理由
- 回歸測試
- Commit／PR／ADR／CI 證據
- 剩餘風險

**整理方式**
- 案例集不是新的 issue tracker，數字與狀態都抄自原始報告，並附連結。
- 不是每個問題都是資安漏洞；未確認的根因標為「未確認」。
- 不公開未修補問題的利用細節。

| 分類 | 內容 | 案例數 |
|---|---|---|
| SEC | 系統本身的資安發現（自我稽核 K／S、擴充功能 SF-1～SF-6） | 18 |
| SC | 軟體供應鏈（npm 安裝腳本、簽章、pnpm 評估） | 4 |
| BUG | 功能缺陷（優先等級錯誤、權限設定、貼上偵測） | 8 |
| ENG | 工程、建置與相容性（換行雜湊、編碼、測試假失敗） | 7 |
| UX | 可用性與無障礙 | 8 |
| RES | 研究與評估限制（負面結果、資料同源、未驗證假設） | 7 |

**狀態**：

| 狀態 | 案例數 |
|---|---|
| Fixed & Verified | 29 |
| Mitigated | 7 |
| Open | 4 |
| Accepted Risk | 3 |
| Deferred | 2 |
| Research Limitation | 6 |
| Preventive Hardening | 1 |

**精選案例**

| 案例 | 學到什麼 |
|---|---|
| [BUG-02](docs/CASEBOOK.md#bug-02) 正式版 DNR 權限設定錯誤，被測試版掩蓋 | 測試要跑在會出貨的那一份上 |
| [BUG-04](docs/CASEBOOK.md#bug-04) Privacy Shield 偵測不到貼上的內容 | 真實網站的事件模型與自動化測試不同；在真實 Chrome 驗收時才發現 |
| [SEC-15](docs/CASEBOOK.md#sec-15) Privacy Shield 的點擊與事件可被網頁偽造 | 網頁能偽造 DOM 事件：內容腳本只接受 `isTrusted` 事件，service worker 再驗證 schema 與來源 |
| [SEC-16](docs/CASEBOOK.md#sec-16) 304 分支用舊設定重新裝回封鎖規則 | 非同步流程中，「使用者剛關掉」與「伺服器剛回應」的競態 |
| [BUG-01](docs/CASEBOOK.md#bug-01) 改善任務的優先等級一律是 P3 | 資料修正要能預覽、留稽核紀錄、能回滾 |
| [SC-01](docs/CASEBOOK.md#sc-01) 依賴套件的安裝腳本預設會執行 | 先確認控制擋住哪個階段，再談它保護了什麼 |
| [ENG-01](docs/CASEBOOK.md#eng-01) 凍結的 `rules_version` 依賴 Windows 換行 | 研究凍結與跨平台的可重現性 |
| [RES-02](docs/CASEBOOK.md#res-02) 165 涉詐網域召回 0.10% | 修誤報可能影響召回；數字變化要確認分母與規則版本，不能過度歸因 |

**仍未解決的問題**

| 案例 | 狀態 | 內容 |
|---|---|---|
| [SEC-17](docs/CASEBOOK.md#sec-17) | Open | 情資清單沒有數位簽章 |
| [SC-02](docs/CASEBOOK.md#sc-02) | Open | 開發機的 attestation 錯誤，根因未確認 |
| [UX-06](docs/CASEBOOK.md#ux-06) | Open | 開關名稱容易混淆 |
| [UX-08](docs/CASEBOOK.md#ux-08) | Open | 一個類別顯示內部代碼 |
| RES 類 | Research Limitation | 需要外部資料或真人才能驗證 |

**原始報告**：[系統自身安全稽核](docs/SELF_SECURITY_AUDIT.md)（7 輪）、[擴充功能資安發現 SF-1～SF-6](docs/SECURITY_FINDINGS.md)、[真實 Chrome 資安回歸](docs/CHROME_SECURITY_REGRESSION.md)、[套件管理器安全評估](docs/PACKAGE_MANAGER_SECURITY_EVALUATION.md)、[UI/UX 審查](docs/UI_UX_REVIEW_2026-11-30.md)、[實驗結果](docs/RESULTS.md)。

## 9. 安全與隱私（Security & Privacy）

**已實作的控制**（細節見圖 09 與 [威脅模型](docs/THREAT_MODEL.md)）：多租戶 RBAC 預設拒絕、PostgreSQL RLS、argon2id、HttpOnly＋SameSite session cookie、CSRF double-submit、TOTP、雜湊鏈稽核紀錄；CSP `script-src 'self'`（分支改由 nginx 送出靜態 CSP，與 `main` 的 per-request nonce 不同）、`frame-ancestors 'none'`；掃描 worker 無法連外；AI 只收已遮蔽的證據且不能觸發動作。

**沒有做到的**：沒有 TLS 與正式部署設定；Secrets 只用 `.env` 環境變數；稽核鏈擁有資料庫管理者權限者仍可重寫；擴充功能情資清單沒有數位簽章；沒有獨立第三方稽核。自我稽核仍有未修項目（[SELF_SECURITY_AUDIT](docs/SELF_SECURITY_AUDIT.md) K1–K10）。**本系統不保證安全。**

**隱私**：預設不外送資料、不造訪可疑網址、不執行受檢檔案；AI Privacy Shield 在瀏覽器本機偵測；聯防只分享秘密分享後的統計且**不具差分隱私**。見 [隱私說明](docs/PRIVACY_POLICY.md)。

**通報**：發現弱點請私下聯絡專案負責人，不要公開 issue 利用細節。

### 帳號與登入安全

- **成員加入**：管理者在「成員與邀請」建立一次性邀請連結（24 小時、單次使用），以可信管道傳給對方，由對方自己設定密碼。管理者不會知道任何人的密碼。
- **密碼**：依 NIST SP 800-63B-4，不要求大小寫或符號組合，**不會要求定期更換**。未啟用兩步驟驗證時至少 15 字元（中文一個字算一個字元，一句好記的話就夠，也可以按「幫我產生一組」讓瀏覽器記住）；**啟用兩步驟驗證後最短 8 字元**。
- **兩步驟驗證**：在「我的帳號」用任何驗證器 App 掃描 QR code 啟用，並保存 10 組單次備用碼。管理者未啟用時，畫面上方會提醒。
- **忘記密碼／遺失手機**：管理者可產生 1 小時有效的重設連結，或重設成員的兩步驟驗證；擁有者自己也無法登入時，在伺服器執行 `docker compose exec -it api python -m app.cli reset-account --email <信箱> [--disable-mfa]`。
- 需要在 `.env` 設定 `CS_MFA_ENCRYPTION_KEY`（產生方式見 `.env.example`），之後不要更換。

### 資安與工程視覺證據

以下截圖來自 2026-11-30 的 `main@19b13a6` 與 CI run [46445611725](https://github.com/Johnnnny0823/CyberShield/actions/runs/46445611725)：

- 敏感資料全是合成的；
- 擴充功能畫面是在 Playwright Chromium 中載入 test build，搭配本機 fixture 頁面拍攝，不是真實 Chrome，也不是真實 AI 網站；
- 完整清單、來源與限制見 [證據索引](docs/screenshots/security/README.md)；
- 未能取得的畫面標為「未錄製」。

| main CI：三個 job 全部通過（CI Evidence） | npm 安裝政策斷言與 registry 簽章驗證（Rendered CI Log） |
|---|---|
| ![GitHub Actions main CI run 46445611725](docs/screenshots/security/ci-1-main-run-summary.png) | ![Hardened npm CI 日誌摘錄](docs/screenshots/security/ci-2-hardened-npm-log.png) |
| **SF-1～SF-6 資安回歸與後端測試（Rendered CI Log）** | **AI Privacy Shield 偵測合成權杖與身分證字號（Controlled Test Environment）** |
| ![SF 回歸 CI 日誌摘錄](docs/screenshots/security/ci-3-sf-regression-log.png) | ![Privacy Shield 警示](docs/screenshots/security/privacy-shield-1-warning.png) |

CI 日誌圖是把 `gh run view --log` 的原始日誌行排成終端機樣式後截圖；日誌行未改寫，也不是 GitHub 網頁本身的截圖。

## 10. 未來工作（Future Work）

以下是**規劃，不是成果**。標為 Planned／Future Research 的項目都還沒有實作，也沒有實驗數據。逐項狀態與近／中／長期時程見 [ROADMAP](docs/ROADMAP.md) §3。

狀態標籤：**Implemented**（已實作、有測試）｜**Experimental**（原型或基準，只在模擬／有限資料驗證，或結果為負面）｜**Planned**｜**Future Research**｜**Pending External Validation**（需要真人、真實企業、合作組織或尚未公布的資料）。

| 主題 | 目前已有 | 接下來 |
|---|---|---|
| **A. Unknown Threat & Phishing Detection** | 165 涉詐網域真實情資、已知網域瀏覽器內封鎖（Implemented）；網址啟發式開發集召回 0.10%（Experimental，負面結果） | 165 時間保留集（Pending External Validation）；RDAP／DNS／TLS、URL 分類、視覺仿冒、繁中語意分析（Future Research）；情資數位簽章（Planned） |
| **B. AI Security & Data Loss Prevention** | AI Privacy Shield 本機偵測與遮罩、Skill／MCP 靜態稽核、企業自訂規則（Implemented）；AgentDojo 靜態基準 24.0%（Experimental） | 傳送前確認、附件分析（Planned）；Context-aware DLP、本地 PII 模型、語意型注入偵測、Agent Runtime Security、MCP 工具呼叫授權（Future Research） |
| **C. Evidence-grounded AI & RAG** | 確定性範本＋輸出驗證、引用式檢索、Human-in-the-loop（Implemented）；KEV／EPSS fixture（Experimental） | 選用式 LLM Provider、Local LLM、ATT&CK 對應（Planned）；混合檢索、生成式 RAG、知識圖譜（Future Research）；一律以範本為 Baseline 做對照實驗 |
| **D. SME Adoption & Security Operations** | 一鍵部署與 `/setup`、總覽頁簡易模式、改善任務與驗證、TOTP（Implemented） | 全站簡易／專業雙模式、排程掃描、報告匯出、通知、Gmail／Outlook／LINE、SSO／Passkey、備份（Planned）；Chrome Web Store（Pending External Validation） |
| **E. Privacy-Preserving Collaborative Defense** | n-of-n 加法秘密分享，**單機多容器模擬**（Experimental；不是真正的跨企業聯防） | mTLS、門檻式分享（Planned）；差分隱私、同態加密、可驗證秘密分享、零知識證明、投毒與串通防禦（Future Research，候選方法，不要求全部實作）；跨組織部署（Pending External Validation） |
| **F. Cyber Deception** | 尚未實作 | Honeytoken、Honeyfile、誘餌資料庫、AI 合成誘餌、協同 honeypot（Future Research，只在隔離的 Security Lab 與合成資料） |
| **G. Self-Security & Trustworthiness** | 自我安全稽核 7 輪（[SELF_SECURITY_AUDIT](docs/SELF_SECURITY_AUDIT.md) 第一～七輪；套件管理器評估不計入）、稽核紀錄外部錨定、安全回歸測試、GitHub Actions CI、npm 安裝腳本停用與 registry 簽章檢查（ADR-044）（Implemented）；[Casebook](docs/CASEBOOK.md) 彙整 52 個案例 | SBOM、Signed Release、Signed Intelligence Feed、repo 秘密掃描、fuzz／property-based 測試、漏洞通報政策（Planned）；獨立第三方稽核（Pending External Validation） |
| **H. Empirical Evaluation** | 165 開發集、AgentDojo、H2／H4 合成資料、H5／H6 模擬（Experimental） | pii-bench-zh、MCPSecBench（Planned）；繁中獨立保留集、獨立標註、使用者測試、真實企業與聯防、成本效益（Pending External Validation） |
| **I. Engineering Optimization & Developer Experience**（工程效能優化與開發品質） | Next.js Standalone 與 Docker 多階段建置、ESLint、TypeScript、自動化回歸測試（Implemented）；Impeccable UI/UX 審查與 v0.1.3-alpha 局部修正（Implemented，未修項目見 [UI/UX 審查](docs/UI_UX_REVIEW_2026-11-30.md) §6.2）；GitHub Actions CI；2026-11-30 評估曾保留 ESLint 與 Next.js（ADR-042，紀錄保留）；2026-12-14 依專案負責人決定在分支 `refactor/vite-frontend` 遷移到 React＋Vite 並採用 Oxlint／Oxfmt（ADR-046，Proposed、未合併；實測結果見[證據導向評估](#8-證據導向評估evidence-based-evaluation)）；套件管理器評估（2026-11-30，結論：保留 npm 10.9 並停用安裝腳本、CI 驗證 registry 簽章；pnpm 因開發碟 exFAT 無法使用 isolated 模式而延後，見 [套件管理器安全評估](docs/PACKAGE_MANAGER_SECURITY_EVALUATION.md)、ROADMAP I6） | SBOM、Signed Release（分支已加入 nginx 映像建置檢查與 gitleaks 秘密掃描，尚未在 GitHub 執行）；負載下的 RAM／CPU 量測（Planned）；持續改善 UI/UX、響應式與無障礙品質（Planned） |

### Future UX Vision

**One Security Platform, Two Levels of Understanding.** 目前只有總覽頁有簡易／專業模式；未來規劃把雙模式擴大到發現事項、改善任務、事件、掃描、情資、AI Security、聯防、報告與設定。兩種模式共用相同資料與安全控制，只改變呈現方式，切換模式不改變權限。**Planned，尚未實作、未經真人驗證**；設計規劃見 [DUAL_MODE_UX_DESIGN](docs/DUAL_MODE_UX_DESIGN.md)（ROADMAP D13）。

### 候選研究方向（Potential Research Directions）

四條**候選**碩士研究方向。**尚未經文獻回顧確認具有學術原創性**，實際題目會依指導教授與實驗室方向調整。每條的研究問題、現有技術基礎、未解決限制與評估方法見 [FUTURE_RESEARCH §3](docs/FUTURE_RESEARCH.md#3-候選碩士研究方向potential-masters-research-directions)。

1. **Privacy-aware Unknown Phishing Threat Detection**：不依賴黑名單、不送出瀏覽紀錄，辨識尚未被通報的詐騙網站。
2. **Evidence-grounded AI Agent Security**：以可追溯證據做提示注入與工具濫用的偵測與授權，並量測受控 Agent 的實際攻擊成功率。
3. **Privacy-Preserving Collaborative Cyber Defense**：多家中小企業只分享威脅統計時，掉線容忍、隱私與偵測早期性的取捨。
4. **AI-assisted Cyber Deception**：以 AI 生成的誘餌取得低誤報的異常存取訊號，並在隔離的 Security Lab 量測可信度、誤報與成本。

### 未完成清單

1. 其他真實情資（165 詐騙 LINE ID、KEV、EPSS）；165 保留集（115 年 11 月起）公布後執行一次評估；提示注入規則在 AgentDojo 上對 important_instructions 攻擊實際上沒有偵測力（見評估協定 §4.5），需要語意型偵測與未看過的中文資料；擴充功能情資清單的數位簽章。
2. LLM provider 實作（需金鑰、租戶 opt-in、資料處理評估）；H1 受試者實驗與倫理審查。
3. Gmail/Outlook OAuth 最小權限整合、LINE Bot 轉傳。
4. H3 排序評估的獨立人工標註真值；H2/H4 的獨立保留測試集。
5. 聯防：mTLS、每方獨立身分、掉線容錯（門檻式分享）、範圍證明、跨主機部署量測。
6. 文獻：R2、R4、R5、R12 全文需由作者以可存取的管道閱讀核對（其餘已完成，見 LITERATURE_VERIFICATION 第四輪）。
7. SSO、passkey、強制所有管理者啟用兩步驟驗證的企業政策、帳號停用 UI、稽核紀錄匯出。
8. 第二階段尚未做的：時間軸每週自動更新只在作者電腦的 Windows 工作排程執行（快照變動需人工審閱後 commit）；擴充功能維持本機載入、暫不送審 Chrome Web Store（作者決定）；知識庫擴充（資安署月報、KEV、ATT&CK）、向量檢索（量測證明需要時）、生成式應變建議、後端自動抓取 GitHub repo（需專用下載器）、Extension Guardian 以外的企業允許／限制清單。
9. 非資安背景使用者操作測試（[USER_TEST_PLAN](docs/USER_TEST_PLAN.md)，未實測）。
10. 需要真人、真實企業或跨組織部署的驗證（H1、H3、H7、真實聯防）：列於 [FUTURE_RESEARCH](docs/FUTURE_RESEARCH.md)，不屬於本階段工程驗收。
11. 擴充功能：Chrome 線上應用程式商店審查、商店安裝時的權限對話框、真正的商店更新——**未測**。真實 Chrome（本機載入）的權限警告、啟用／關閉、重啟與同步已手動驗收（2026-11-30，[紀錄](docs/CHROME_MANUAL_ACCEPTANCE.md)）；12 小時自動同步與模擬更新另以 E2E 驗證。

v0.1.0-alpha 之後的研究工作依五類整理在 [FUTURE_RESEARCH §0](docs/FUTURE_RESEARCH.md#0-v010-alpha-之後的研究工作總覽)：**真人使用者測試**、**獨立資料集**、**AI 模型整合**、**正式企業聯防**、**進階密碼學**。

## 11. 安裝（Installation）

需要：一台 Windows、macOS 或 Linux 電腦，並安裝 [Docker Desktop](https://www.docker.com/products/docker-desktop/)（安裝後先開啟一次）。

**步驟 1：執行安裝指令**（會自動產生所有密碼、啟動系統，並顯示一組「設定碼」）

Windows（在專案資料夾開啟 PowerShell）：

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

macOS／Linux：

```sh
sh setup.sh
```

**步驟 2：建立公司與第一個帳號**——用瀏覽器開啟 <http://127.0.0.1:3000/setup>，輸入步驟 1 顯示的設定碼、公司名稱、你的名字、Email 與密碼（15 個字元以上即可，一句好記的話也行）。設定碼只在還沒有任何帳號時有效。

**步驟 3：開始使用**——登入後建議依序：到「我的帳號」開啟兩步驟驗證 →「成員與邀請」邀請同事 →「企業資產」登錄要保護的系統 →「訊息／URL 檢查」貼上可疑訊息試用。

**（選用）安裝瀏覽器擴充功能**：見下方「本機開發」的擴充功能段落；連線 Dashboard 時，由管理者在「設定 → 瀏覽器裝置權杖」按「產生綁定碼」，在擴充功能設定頁輸入 8 碼即可，不必複製長權杖。

### 想先看示範資料

```powershell
docker compose exec api python -m app.cli seed-demo
```

會建立三家「示範企業」（`owner@demo-a.test` 等），密碼為 `.env` 中的 `CS_DEMO_PASSWORD`（留空則隨機產生並顯示一次）。示範資料都會標示「示範資料」。

### 其他說明

- `migrate` 服務會自動執行資料庫 migration 並匯入事件知識庫。臺灣事件時間軸約每週更新：`cd backend && uv run python -m app.cli kb-refresh-incidents` 後再重啟 migrate（見 `docs/INCIDENT_INTELLIGENCE.md` §4.1）。
- 從 v0.1.2-alpha（含）以前的資料升級：舊版建立的改善任務優先等級一律是 P3（P1-1）。先執行 `docker compose exec api python -m app.cli fix-task-priority` 查看會改哪些任務（Dry Run，不寫入），確認後加 `--apply`；需要還原時用 `--rollback <run>`。人工設定過的優先等級不會被覆寫。
- 不想用安裝腳本時，可複製 `.env.example` 為 `.env` 並把所有 `change-me-*` 換成隨機值；**API 啟動時若偵測到仍是範例值會拒絕啟動**。

建立真實企業的擁有者帳號：

```powershell
docker compose exec -it api python -m app.cli create-tenant --name "我的公司" --email owner@example.com
```

服務：`db`（PostgreSQL 17，僅綁 127.0.0.1:5433）、`migrate`、`api`（:8000）、`worker`（位於 internal 網路，**無法連外**，內含 Gitleaks v8.30.1、Semgrep 1.187.0、OSV-Scanner 2.7.1、Trivy 0.76.2）、`frontend`（:3000）、`node-a/b/c`（聯防聚合節點）。所有應用容器皆非 root、唯讀根目錄、`cap_drop: ALL`、`no-new-privileges`，不掛載 Docker socket。

聯防分程序執行（協調者與各企業 client 為不同程序；仍為同主機模擬）：`docker compose run --rm api python -m app.cli federation-open`，再對每家企業執行 `federation-submit --round <id> --tenant-id <id>`，最後 `federation-finalize --round <id>`。

聯防使用容器節點：在 `.env` 設定 `CS_FEDERATION_NODE_URLS=node-a=http://node-a:8100;node-b=http://node-b:8100;node-c=http://node-c:8100`；留空則在 API 行程內模擬三個節點。

## 12. 開發與測試（Development & Testing）

### 本機開發

需求：Python 3.12＋[uv](https://docs.astral.sh/uv/)、Node 22、Docker（只用來跑 PostgreSQL）。

```powershell
docker compose up -d db
```

```powershell
cd backend; uv sync; uv run alembic upgrade head; uv run python -m app.cli kb-import
```

```powershell
cd backend; uv run uvicorn app.main:app --reload --port 8000
```

```powershell
cd backend; uv run python -m app.worker
```

```powershell
cd frontend; npm ci; npm run dev
```

瀏覽器擴充功能（詳見 [BROWSER_EXTENSION](docs/BROWSER_EXTENSION.md)）：

```powershell
cd extension; npm ci; npm run build
```

`frontend/.npmrc` 與 `extension/.npmrc` 設定 `ignore-scripts=true`：`npm ci`／`npm install` 不會執行依賴套件的安裝腳本（ADR-044）。這只限制安裝階段，不能阻止套件在執行時的惡意行為。若新依賴確實需要安裝腳本，用 `npm rebuild <套件> --ignore-scripts=false` 顯式處理，並在 PR 中說明。

在 Chrome 開啟 `chrome://extensions`、啟用開發人員模式，「載入未封裝項目」選擇 `extension/dist`。要回報到 Dashboard，請由管理者在「設定 → 瀏覽器裝置權杖」建立權杖，填入擴充功能設定頁。

程式碼掃描的本機工作區必須位於 `CS_SCAN_WORKSPACE_ROOTS` 指定的根目錄內，且資產需由管理者記錄授權。

### 測試

每個 pull request 與 `main` 的 push 都會由 [GitHub Actions CI](.github/workflows/ci.yml) 自動執行下表的 lint、型別、後端 pytest、前端獨立 E2E、擴充功能 Vitest 與 Chromium E2E、依賴稽核與研究凍結檢查（Docker 堆疊模式與冒煙測試仍在本機執行，見 [工程現代化評估](docs/ENGINEERING_MODERNIZATION.md) §2）。目前是 CI 加上**部分**安全檢查（ruff `S` 規則、pip-audit、npm audit、npm 安裝腳本政策斷言、`npm audit signatures` registry 簽章與 provenance 檢查、研究凍結檢查；簽章檢查不是惡意套件偵測，見 [套件管理器安全評估](docs/PACKAGE_MANAGER_SECURITY_EVALUATION.md)），**尚未**具備完整 DevSecOps：沒有 SBOM 與簽章發布。分支 `refactor/vite-frontend` 另加入 Oxfmt 格式檢查、nginx 映像安全標頭檢查與 gitleaks 秘密掃描；這些步驟只在本機演練過，**尚未在 GitHub Actions 上執行**。

兩欄結果來源不同，不要混用：

- **main CI**：GitHub Actions run [46445611725](https://github.com/Johnnnny0823/CyberShield/actions/runs/46445611725)，`main@19b13a6`，ubuntu-24.04，2026-11-30。
- **v0.1.3-alpha**：發布前在本機 Windows 實際執行，見 [PROGRESS](docs/PROGRESS.md) 與 [驗收紀錄](docs/RELEASE_ACCEPTANCE_v0.1.3-alpha.md)。

| 類型 | 指令 | main CI | v0.1.3-alpha（本機） |
|---|---|---|---|
| 後端單元＋整合（PostgreSQL 測試庫） | `cd backend; uv run pytest` | 277 passed、1 skipped | 278 passed |
| Lint／型別 | `cd backend; uv run ruff check .; uv run ruff format --check .`；`cd frontend; npm run lint; npm run format:check; npx tsc --noEmit`（main 為 `npx eslint src e2e`）；`cd extension; npx tsc --noEmit` | 通過 | 通過 |
| E2E（獨立環境：自動建立 `cybershield_e2e` 資料庫、API＋worker、前端） | `cd frontend; npx playwright install chromium; npm run test:e2e` | 19 passed | 19 passed |
| E2E（對執行中的 Docker 堆疊） | 設定 `CS_E2E_BASE_URL=http://127.0.0.1:3000`、`CS_E2E_API_URL=http://127.0.0.1:8000`、`CS_DEMO_PASSWORD`（必須與 `.env` 相同，否則登入失敗會觸發來源限流）後 `cd frontend; npx playwright test` | 不在 CI 執行 | 未重跑此模式；發布前以 Playwright 對 Docker 環境做了 8 頁驗收，見驗收紀錄 §3.1 |
| 擴充功能單元（含與後端共用的 31 項測試向量、延遲、安全回歸） | `cd extension; npm test` | 96 passed | 96 passed |
| 擴充功能 E2E（真實 Chromium；正式版／測試版 manifest 權限一致性＋測試版功能、封鎖生命週期、信任邊界 SF-1～SF-6、Privacy Shield 貼上偵測） | `cd extension; npm run test:e2e` | 30 passed | 30 passed |
| Docker 冒煙測試 | `docker compose up -d --build`；`alembic current`；`cd backend; uv run python scripts/smoke_stack.py`（需 `CS_DEMO_PASSWORD`） | 不在 CI 執行 | 正式 Docker 環境重建後驗收通過（驗收紀錄 §3.1） |
| 依賴弱點與供應鏈 | `uvx pip-audit -r <uv export>`；`npm audit`；`npm audit signatures`（frontend、extension） | pip-audit 沒有已知弱點；簽章驗證：frontend 354 個套件有 registry 簽章、88 個有 attestation；extension 48／25 | 0 個已知弱點（當時尚未有簽章檢查） |
| 研究實驗與 Security Lab | `cd backend/experiments; uv run --project .. python <h2_phishing_eval｜h4_ai_tools_eval｜h5_secure_aggregation｜h6_federated_detection｜h9_kb_retrieval_eval｜security_lab>.py` | 見 [RESULTS](docs/RESULTS.md) |

**分支 `integration/exposure-vite`（GOAL V3.0，2026-12-15，本機 Windows 實跑；遠端 CI 結果見 Draft PR #5）**：後端 pytest 319 passed、0 skipped；前端 E2E 22 passed（含 Exposure 匯入 2 項）——分別對 vite preview 與全新安裝的 docker compose 部署各跑一次；擴充功能 Vitest 96、E2E 30 passed；全路由走查（桌面＋手機 36 次頁面載入）axe WCAG 2.2 AA 違規 0；gitleaks（101 commits）0；pip-audit／npm audit 0；Exposure 凍結基準 127 案例 123 通過、核心門檻違反 0（剩 4 件為不支援的 Greenbone 25 自訂 CSV）。凍結基準是白箱回歸測試，同一批案例也用於引導修補，不是保留集。

**GOAL V3.1 獨立審查修正（同分支）**：審查指出的三個問題在 `c90889b` 都已重現並修正（ADR-045「勘誤 IR」）：弱點清單冒用 nmap 名稱可讓 nmap 項目結案、人工確認被列為「已驗證修補」、缺少掃描時間或掃描未完成仍自動結案。新增 13 項獨立回歸測試，在 `c90889b` 上全部失敗，修正後全部通過。後端 pytest 334 passed、0 skipped（本機 Windows）；前端 E2E 22 passed；擴充功能 Vitest 96 passed；凍結基準仍為 123/127、核心違反 0。可用性結果只來自 AI 模擬評估，不是真人研究；企業效益尚未驗證。

**分支 `refactor/vite-frontend`（2026-12-14，本機 Windows 實跑，不是 GitHub CI）**：後端 pytest 278 passed；前端 E2E（vite build＋vite preview）20 passed；`tsc --noEmit`、`oxlint --deny-warnings`、ESLint（react-hooks）、`oxfmt --check` 通過；擴充功能 Vitest 96、E2E 30 passed；`npm audit` 0；nginx 容器部署驗證 `scripts/verify-deployment.mjs` 18／18。細節見 [ADR-046](docs/DECISIONS.md) 與 [工程現代化評估 §7](docs/ENGINEERING_MODERNIZATION.md)。

### 專案結構

```
backend/        FastAPI API、分析器、掃描 worker、聯防原型、事件知識庫、Alembic migrations、tests、experiments、scripts
frontend/       React 19 + Vite + react-router 繁中 UI（nginx 容器）、Playwright E2E
extension/      Chrome MV3 擴充功能（esbuild＋TypeScript）、Vitest、Playwright 擴充功能 E2E
fixtures/       intel（fixture 情資）、rules（前後端共用規則與測試向量）、kb（知識庫原文與案例）、datasets（H2/H4）、lab（Security Lab 情境）、code（刻意含弱點的合成程式）
docker/         PostgreSQL 初始化（建立最小權限角色 cs_app）
docs/           架構、威脅模型、決策、路線圖、驗收、文獻、實驗計畫與結果、進度
```

### 文件

[架構](docs/ARCHITECTURE.md)｜[威脅模型](docs/THREAT_MODEL.md)｜[技術決策](docs/DECISIONS.md)｜[規格審查](docs/SPEC_REVIEW.md)｜[路線圖](docs/ROADMAP.md)｜[驗收標準](docs/ACCEPTANCE.md)｜[功能—研究追溯](docs/FEATURE_TRACEABILITY.md)｜[文獻與查證狀態](docs/LITERATURE.md)｜[文獻書目查證紀錄](docs/LITERATURE_VERIFICATION.md)｜[競品與既有方案比較](docs/COMPETITIVE_LANDSCAPE.md)｜[實驗計畫](docs/EXPERIMENT_PLAN.md)｜[實驗結果](docs/RESULTS.md)｜[評估協定](docs/EVALUATION_PROTOCOL.md)｜[保留集凍結紀錄](docs/HOLDOUT_FREEZE.md)｜[資料來源登錄](docs/DATASET_SOURCES.md)｜[展示流程](docs/DEMO.md)｜[Demo 影片腳本](docs/DEMO_VIDEO_SCRIPT.md)｜[架構圖](docs/diagrams/README.md)｜[使用者測試計畫](docs/USER_TEST_PLAN.md)｜[進度與測試紀錄](docs/PROGRESS.md)｜[未來研究](docs/FUTURE_RESEARCH.md)

第二階段：[規格（原文）](CyberShield_AI_Phase2.md)｜[規格審查與範圍縮減](docs/PHASE2_REVIEW.md)｜[瀏覽器擴充功能](docs/BROWSER_EXTENSION.md)｜[事件知識庫](docs/INCIDENT_INTELLIGENCE.md)｜[Security Lab](docs/SECURITY_LAB.md)｜[系統自身安全稽核](docs/SELF_SECURITY_AUDIT.md)｜[可用性與安全強化審查](docs/PRODUCT_USABILITY_REVIEW.md)｜[雙模式 UX 設計規劃](docs/DUAL_MODE_UX_DESIGN.md)｜[隱私說明](docs/PRIVACY_POLICY.md)｜**[學習指南](docs/LEARNING_GUIDE.md)**｜**[工程與資安案例集](docs/CASEBOOK.md)**｜[資安與工程視覺證據](docs/screenshots/security/README.md)

## 13. 已知限制（Limitations）

- 真實情資只有 165 涉詐網域（已被停止解析者）；URL 分析不連線、不展開短網址。網址啟發式在 9.7 萬個真實詐騙網域上的主要判定召回只有 0.10%（ADR-039 調整後、開發集；調整前 0.38%，兩者分母相同，差異無法逐項歸因，見 [Casebook RES-02](docs/CASEBOOK.md#res-02)），115 年 11 月起的保留集尚未公布、尚未評估，評估版本已凍結（[評估協定](docs/EVALUATION_PROTOCOL.md)、[凍結紀錄](docs/HOLDOUT_FREEZE.md)）。
- 提示注入偵測（Web Agent Shield、Skill 稽核）在獨立基準 AgentDojo 上整體 24.0%、誤報 0／527，但只認得「忽略先前指示」這類明說句型；AgentDojo 最有效的 important_instructions 攻擊只有 8.1%，禮貌包裝的攻擊幾乎全漏（英文、範本生成資料；結果檔 `docs/results/external/20261129T135523Z_agentdojo.json`）。
- 獨立資料集：沒有找到可合法使用的繁中詐騙訊息全文、臺灣格式個資、真實 Skill／MCP 設定資料集（[資料來源](docs/DATASET_SOURCES.md)）。
- 簡易模式與改善任務**沒有真人使用者測試**；測試計畫見 [USER_TEST_PLAN](docs/USER_TEST_PLAN.md)（未實測）。
- **外部 LLM 未整合**；AI 說明一律由確定性範本產生。
- OSV-Scanner／Trivy 需由管理者提供離線漏洞資料庫（`CS_OFFLINE_VULN_DB_DIR`）才會執行。
- 在 Windows 主機直接執行掃描時沒有 cgroup 資源限制；資源隔離以 worker 容器為準。
- 聯防：節點在同一主機（模擬信任域）、共用 bearer token（非 mTLS）、總計數本身仍可能洩漏資訊（N−1 方串通可推得剩餘一方）、**不具差分隱私**、不防惡意輸入或投毒。UI 按鈕的回合在同一程式內執行各企業 client；CLI 分程序版雖讓協調者不讀企業資料，但仍共用同一主機與資料庫。
- 研究結果：H2/H4 使用與規則同作者撰寫的合成資料，結果偏樂觀；H1、H3、H7 尚未驗證。
- 文獻：R1–R14 皆完成書目查證，其中 10 篇已以全文（或正式版摘要）逐字核對；R2、R4、R5、R12 因付費牆、人機驗證或網站阻擋仍未讀全文（[LITERATURE](docs/LITERATURE.md)）。
- 稽核雜湊鏈：並行分叉已修正（advisory lock），但擁有資料庫管理者權限者仍可重寫整條鏈。
- 瀏覽器擴充功能：(a) ScamLens 的頁面內容（DOM）分析只在使用者按下時執行（`activeTab`），沒分析的頁面不會被檢查內容；(b) 使用者明確啟用後的自動封鎖只涵蓋 165 清單上已知的網域（ADR-040），清單**沒有數位簽章**、過期時只提示不停用封鎖；AI Privacy Shield 依賴各 AI 網站的 DOM；未經 Chrome Web Store 審查。真實 Chrome 手動驗收 2026-11-30 通過（本機載入，[紀錄](docs/CHROME_MANUAL_ACCEPTANCE.md)），但商店安裝時的權限對話框與商店更新未測。
- 事件知識庫的原文段落很小（28 段、6 案）；臺灣案例以新聞全文為準，未直接查閱公開資訊觀測站原文。1,550 起時間軸事件為第三方彙整（ipas-quiz，經營者同意），本專案未逐筆查證，統計只反映公開報導。
- Security Lab 與 H2／H4 共用作者自寫資料，不是獨立驗證。
- 其餘系統自身弱點見 [SELF_SECURITY_AUDIT](docs/SELF_SECURITY_AUDIT.md)（K1–K10）。擴充功能信任邊界的六項修補與剩餘風險，見 [SECURITY_FINDINGS](docs/SECURITY_FINDINGS.md)。

## 14. 授權（License）

本 repository **目前沒有 LICENSE 檔案**。依著作權法預設，未取得作者書面同意前，不得複製、修改或再散布本專案程式碼與文件；授權條款由專案負責人決定後另行加入。第三方元件依其各自授權（見 [DEPENDENCIES](docs/DEPENDENCIES.md)）；事件時間軸資料（ipas-quiz）經營者同意使用，不隨本專案再授權。
