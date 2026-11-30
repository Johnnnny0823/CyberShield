# 開發路線圖（ROADMAP）

> 2026-11-30 改版（Research Prototype **v0.1.1-alpha** 之後）。本檔回答三件事：現在做到哪裡、接下來近／中／長期要做什麼、每一項目前是什麼狀態。
> 詳細研究問題與方法在 [`FUTURE_RESEARCH.md`](FUTURE_RESEARCH.md)；技術決策在 [`DECISIONS.md`](DECISIONS.md)；實際測試證據在 [`PROGRESS.md`](PROGRESS.md)。
> **本檔是規劃，不是成果**：標為 Planned／Future Research 的項目都還沒有實作，也沒有實驗數據。

## 0. 長期願景

CyberShield AI 以 **Cybersecurity Democratization（資安普及化）** 為核心，目標是降低缺乏專職資安人員、技術能力與預算的中小企業的防護門檻。希望把資安管理串成一條完整流程：

風險發現 → 證據分析 → 風險排序 → 應變建議 → 改善處置 → 重新驗證 → 隱私保護型協同防禦

本專案目前是**個人長期 Side Project、研究原型與資訊安全研究所申請作品集**，不是商業產品。希望進入研究所後，結合指導教授與實驗室資源繼續深化；實際研究題目會依指導教授的方向調整。

## 1. 狀態標籤

| 標籤 | 意義 | 判定依據 |
|---|---|---|
| **Implemented** | 已實作，有自動化測試或實際執行紀錄 | 程式碼＋`PROGRESS.md` 中的測試結果 |
| **Experimental** | 已有原型或基準，但只在模擬、合成資料或有限資料上驗證；或結果為負面、尚不足以實用 | `RESULTS.md`、`EVALUATION_PROTOCOL.md` |
| **Planned** | 工程上可做、方向明確，尚未開始 | — |
| **Future Research** | 需要研究設計、文獻回顧或新方法；尚未開始 | `FUTURE_RESEARCH.md` |
| **Pending External Validation** | 需要真人、真實企業、合作組織、尚未公布的資料或外部審查；目前條件下無法完成 | `FUTURE_RESEARCH.md` §0、§1 |

同一個主題常常是「基本版 Implemented，進階版 Future Research」，表中會拆開寫。

## 2. 時程規劃

時程是預估，依個人時間與研究所進度調整。

### 2.1 近期（0–6 個月）：鞏固研究原型

目標：不擴大功能範圍，把現有成果變得**可重現、可評估、可信任**。

- 165 保留集資料公布後，依凍結紀錄執行**一次**評估（A2）。
- 跑已確認可用、但還沒跑的外部基準：MCPSecBench、pii-bench-zh（H3、H2）。
- 情資清單數位簽章、Signed Release、SBOM、漏洞通報政策（A10、G5–G7、G12）。
- ~~CI 自動回歸測試~~（2026-11-30 完成，ADR-042）；fuzz／property-based 測試、repo 秘密掃描（G3、G9、G10）。
- 依 `USER_TEST_PLAN.md` 招募非資安背景使用者，做第一輪可用性測試（H8，需受試者）。
- 補齊文獻：R2、R4、R5、R12、D2 全文核對。
- I1–I4 已於 2026-11-30 評估（[ENGINEERING_MODERNIZATION](ENGINEERING_MODERNIZATION.md)、ADR-042）：採用 GitHub Actions CI（尚非完整 DevSecOps），保留 ESLint 與 Next.js；負載下的資源量測、Docker 建置驗證、SBOM、秘密掃描仍待做；I5 的 Impeccable 審查與局部 UX 修正已於 v0.1.3-alpha 完成，未修項目依使用者測試再排。

### 2.2 中期（6–18 個月）：研究化與小規模實證

目標：選出 1–2 個研究主題，建立對照實驗與獨立評估。

- 選用式 LLM Provider 與 Local LLM，**以既有確定性範本為 Baseline** 做對照實驗（C1、C2、H7）。
- 未知詐騙網站偵測的特徵研究（RDAP／DNS／TLS、URL 分類、視覺仿冒），先在離線資料上評估（A3–A6）。
- 語意型提示注入偵測，以未看過的基準檢驗（B6、B7、H4）。
- 門檻式秘密分享、mTLS 與獨立身分，跨主機部署（E1–E3）。
- 風險排序（H3）的獨立人工標註。
- Gmail／Outlook／LINE 最小權限整合評估、排程掃描、稽核報告匯出（D3、D5、D10）。
- 全站簡易／專業雙模式（D13，[設計規劃](DUAL_MODE_UX_DESIGN.md)）：先做 Phase 0–1（設計規範；發現事項、改善任務），依使用者測試結果決定各頁的白話呈現。

### 2.3 長期（研究所階段）：學術研究與真實場域

目標：在指導教授與實驗室支持下，產出可發表、可重現的研究。

- 四條候選碩士研究方向之一（`FUTURE_RESEARCH.md` §3）。
- 真實中小企業導入、真實跨組織聯防、成本效益與長期成效研究（H9–H11）。
- 進階隱私技術比較：差分隱私、同態加密、可驗證秘密分享、零知識證明（E4–E10）。
- Cyber Deception 研究，只在隔離的 Security Lab 與合成資料上進行（F）。
- 獨立第三方安全稽核（G1）。

## 3. 主題路線圖與狀態總表（A–I）

「時程」欄：近＝近期、中＝中期、長＝長期、—＝已完成或持續維護。

### A. Unknown Threat & Phishing Detection（未知威脅與釣魚偵測）

核心研究問題：如何在不依賴已知黑名單、不過度侵犯使用者隱私的情況下，辨識尚未被通報的新型詐騙網站？

| # | 項目 | 狀態 | 現況與證據 | 時程 |
|---|---|---|---|---|
| A1 | 真實威脅情資：165 涉詐網域 | Implemented | 單一真實來源，管理者匯入（ADR-038）；其餘情資為 fixture（標示為測試資料） | — |
| A1′ | 多來源威脅情資整合 | Planned | 候選：165 詐騙 LINE ID、KEV、EPSS（需確認授權） | 中 |
| A2 | 165 涉詐網域時間保留集評估 | Pending External Validation | 協定與凍結已完成（`HOLDOUT_FREEZE.md`）；115 年 11 月起資料**尚未公布**。開發集召回 0.10%（負面結果，保留） | 近 |
| A3 | RDAP、DNS、TLS 憑證風險特徵 | Future Research | 目前分析器**刻意不連線**；需先解決「查詢本身是否洩漏使用者正在看的網址」 | 中 |
| A4 | URL 機器學習分類 | Future Research | 目前為規則式；需要獨立、依時間切分的資料 | 中 |
| A5 | DOM 網頁結構與登入表單分析 | Implemented（規則式、手動觸發） | ScamLens：密碼欄非 HTTPS、品牌登入頁、跨網域表單等；使用者按下才分析（`activeTab`） | — |
| A6 | 品牌及網頁視覺仿冒辨識 | Future Research | 目前只有品牌名稱與網域不一致的文字規則 | 中 |
| A7 | 繁體中文社交工程語意分析 | Implemented（規則式）／Future Research（語意模型） | 繁中＋英文關鍵詞規則；「要求帳密」只看關鍵字共現，不理解句意（ADR 記錄） | 中 |
| A8 | 多訊號風險融合 | Experimental | H2：組合條件**沒有**優於只用文字規則（同作者合成資料，負面結果） | 中 |
| A9 | 隱私優先的即時風險提醒 | Implemented（已知清單）／Future Research（未知網站） | 擴充功能使用者明確啟用後，以 declarativeNetRequest 在瀏覽器內封鎖 165 清單網域，擴充功能看不到瀏覽紀錄（ADR-040） | 中 |
| A10 | 威脅情資數位簽章與更新完整性 | Experimental（完整性）／Planned（簽章） | 已有 sha256＋數量＋ETag 檢查、更新失敗保留上一份；**沒有數位簽章** | 近 |

### B. AI Security & Data Loss Prevention（AI 安全與資料外洩防護）

研究時必須區分「**靜態內容辨識能力**」與「**受控 Agent 的實際攻擊成功率**」：前者是本專案目前量測的，後者尚未量測，兩者不可混為一談。

| # | 項目 | 狀態 | 現況與證據 | 時程 |
|---|---|---|---|---|
| B1 | AI Privacy Shield：本機偵測與遮罩 | Implemented | 在 6 個 AI 網站偵測金鑰、身分證字號、手機、卡號並提醒遮罩；E2E 驗證輸入內容不出現在任何網路請求 | — |
| B1′ | AI Privacy Shield 傳送前確認（攔截送出） | Planned | 目前只提醒與遮罩，不攔截送出 | 近 |
| B2 | Context-aware DLP | Future Research | 目前依格式與檢查碼判斷，不看上下文 | 中 |
| B3 | 本地端 PII 辨識模型 | Future Research | 目前為規則＋檢查碼；需在本機執行、不外送 | 中 |
| B4 | 文件與附件敏感資料分析 | Planned | 上傳檔案、截圖目前列為「保護不到的管道」 | 中 |
| B5 | 企業自訂資料安全政策 | Implemented（基本版） | 擴充功能「企業自訂機密規則」，含 ReDoS 防護（K9）；尚無集中派送 | 中 |
| B6 | Prompt Injection 偵測 | Implemented（規則式）／Future Research（語意） | Web Agent Shield 與 Skill 稽核的句型規則 | 中 |
| B7 | Indirect Prompt Injection 防禦 | Experimental | AgentDojo 靜態基準：整體 24.0%、important_instructions 8.1%、誤報 0／527（負面結果，規則未為基準調整） | 中 |
| B8 | Agent Runtime Security | Future Research | 目前只有靜態稽核，沒有執行期監控 | 長 |
| B9 | MCP 設定稽核 | Implemented（靜態） | 未鎖版、過寬檔案根目錄、明文秘密、工具描述投毒等規則 | — |
| B9′ | MCP Tool Call Authorization（執行期授權） | Future Research | 尚未實作 | 長 |
| B10 | AI Skill Supply Chain Security | Implemented（靜態） | Skill 稽核、版本差異比較、GitHub 頁面「送到 Scanner」（不由後端抓取，ADR-028） | — |
| B11 | AgentDojo 等外部研究基準 | Experimental | AgentDojo 基準已跑一次，之後**不能再當獨立證據**；需要未看過的基準 | 中 |

### C. Evidence-grounded AI & RAG（以證據為本的 AI 與檢索增強生成）

保留既有**確定性規則與範本作為 Baseline**；任何 AI 功能都要透過對照實驗證明正確性、可理解性、成本與實際額外價值。

| # | 項目 | 狀態 | 現況與證據 | 時程 |
|---|---|---|---|---|
| C0 | 確定性範本說明＋輸出驗證層 | Implemented | AI 說明由範本產生；schema 驗證與 Evidence 引用檢查（ADR-010） | — |
| C1 | 正式且可選用的 LLM Provider | Planned | **未整合**；需授權、資料處理約定、租戶 opt-in | 中 |
| C2 | Local LLM | Planned | 未整合；需評估硬體成本 | 中 |
| C3 | Hybrid Retrieval 與 Reranking | Future Research | 目前 pg_trgm＋全文檢索（ADR-027）；量測不足時才導入向量檢索 | 中 |
| C4 | Evidence-grounded RAG | Implemented（引用式檢索）／Future Research（生成式） | 回答由已查證段落＋範本組成，每句附來源，證據不足時明示「無法確認」（ADR-026） | 中 |
| C5 | Cybersecurity Knowledge Graph | Future Research | 現有的是候選事件關聯圖（時間窗、資產、帳號、指標），不是知識圖譜 | 長 |
| C6 | MITRE ATT&CK Mapping | Planned | 尚未實作 | 中 |
| C7 | CVE、CWE、KEV、EPSS 整合 | Experimental | KEV／EPSS 以 fixture adapter 接入排序（標示測試資料）；OSV-Scanner／Trivy 需管理者提供離線漏洞庫才會執行 | 中 |
| C8 | 臺灣官方資安事件與應變知識庫 | Implemented（小規模） | 21 段官方原文、6 件案例、1,550 起時間軸（第三方彙整，未逐筆查證） | 中 |
| C9 | AI 幻覺、提示詞注入與知識庫污染防護 | Implemented（輸出驗證、注入測試）／Future Research（知識庫污染） | — | 中 |
| C10 | Human-in-the-loop | Implemented | 所有處置需人工決策；瀏覽器事件一律待確認；不自動執行處置 | — |

### D. SME Adoption & Security Operations（中小企業導入與資安維運）

設計原則：**非資安專業人員看得懂**、低維運成本、改善要能被驗證。

| # | 項目 | 狀態 | 現況與證據 | 時程 |
|---|---|---|---|---|
| D1 | 一鍵部署及帳號初始化 | Implemented | `setup.ps1`／`setup.sh` 產生隨機秘密；`/setup` 網頁初始化；2026-11-30 拋棄式環境全新安裝 3 輪通過 | — |
| D2 | Chrome Web Store 上架 | Pending External Validation | 作者決定暫不送審；權限已依政策核對；真實 Chrome 手動驗收 2026-11-30 通過（本機載入） | 中 |
| D2′ | Edge 相容性評估 | Planned | 未測 | 中 |
| D3 | Gmail、Outlook、LINE 安全檢查整合 | Planned | 目前只支援手動轉貼；需另立 ADR 與 OAuth 最小權限設計 | 中 |
| D4 | GitHub、GitLab 授權安全稽核 | Planned | 目前使用者下載後上傳；後端抓取需專用下載器與 SSRF 防護（ADR-028） | 中 |
| D5 | 排程式安全掃描 | Planned | 目前沒有背景排程 | 中 |
| D6 | 企業資安風險摘要 | Implemented（Dashboard 簡易模式） | 匯出式摘要報告尚未實作 | 中 |
| D7 | 企業安全政策管理 | Planned | — | 中 |
| D8 | Incident Response Playbook | Implemented（引用式） | 依發現事項引用官方應變段落；生成式建議未實作 | 中 |
| D9 | 改善任務與到期通知 | Implemented（任務）／Planned（通知） | 完成須重新掃描或第二人確認（ADR-037）；接受風險到期在讀取時重開（ADR-041）；沒有主動通知 | 中 |
| D10 | 資安稽核報告匯出 | Planned | 稽核紀錄有雜湊鏈與外部錨定，但沒有匯出功能 | 中 |
| D11 | SSO、Passkey | Planned | 目前有 argon2id 密碼與 TOTP 兩步驟驗證 | 中 |
| D12 | Backup & Disaster Recovery | Planned | 尚未提供備份與還原流程 | 近 |
| D13 | 全站簡易／專業雙模式（Guided／Expert Mode） | Planned | 目前只有總覽有簡易模式，切換鈕也只在總覽顯示（2026-11-30 修正：原本每頁都有切換鈕但其他頁不會改變）。規劃涵蓋 12 類頁面（發現事項與明細、改善任務、事件紀錄、安全掃描、威脅情資、AI Security、應變知識、企業聯防、報告、設定），依 Phase 0–5 推進。兩種模式共用相同資料、API、風險引擎與安全控制，只改變資訊呈現；View Mode 不等於權限，切換不得造成狀態異動或權限提升。宜先參考第一輪使用者測試（H8）。設計規劃：[DUAL_MODE_UX_DESIGN.md](DUAL_MODE_UX_DESIGN.md) | 中 |

### E. Privacy-Preserving Collaborative Defense（隱私保護協同防禦）

下列多為**候選研究方法，不要求全部實作**；應依研究問題、威脅模型、安全假設、通訊成本與運算負擔比較後選擇。
**目前已實作的只有 n-of-n 加法秘密分享**（ADR-012），與同態加密等其他密碼學技術是不同的東西。**目前的單機多容器原型不是真正的跨企業聯防。**

| # | 項目 | 狀態 | 現況與證據 | 時程 |
|---|---|---|---|---|
| E0 | 加法秘密分享安全聚合（3 節點） | Experimental | 單機多容器模擬、3 家合成企業；只防誠實但好奇；H5 效能與 H6 模擬（假設參數） | — |
| E1 | 跨主機獨立聯防節點 | Pending External Validation | 需要多個獨立管理域 | 中 |
| E2 | mTLS 與獨立參與者身分 | Planned | 目前節點共用 bearer token | 中 |
| E3 | Threshold Secret Sharing（掉線容錯） | Planned | 目前 n-of-n，任一方缺席整輪中止；候選 Shamir (k, n)（R10） | 中 |
| E4 | Secure Multi-Party Computation（一般化） | Future Research | 目前只做加總 | 長 |
| E5 | Homomorphic Encryption | Future Research | 未實作；需與秘密分享比較成本 | 長 |
| E6 | Differential Privacy | Future Research | 總和本身會洩漏（N−1 方串通可推得剩餘一方，已有測試記錄） | 長 |
| E7 | Verifiable Secret Sharing | Future Research | — | 長 |
| E8 | Zero-Knowledge Proof（輸入範圍證明） | Future Research | — | 長 |
| E9 | Data Poisoning Defense | Future Research | 目前不防惡意輸入 | 長 |
| E10 | Collusion Resistance | Future Research | 串通推論已在 M5 測試中記錄為已知限制 | 長 |
| E11 | Communication Optimization | Future Research | H5 已量測通訊量，可作比較起點 | 長 |
| E12 | Federated Threat Detection | Future Research | 目前只聚合威脅類別計數，不做模型學習 | 長 |

### F. Cyber Deception（欺敵防禦）

所有研究**限定於合法授權資產、合成資料與隔離的 CyberShield Security Lab**；不公開部署有未受控弱點的服務、不生成真實可用的憑證。詳細規劃見 `FUTURE_RESEARCH.md` §5。

| # | 項目 | 狀態 | 備註 | 時程 |
|---|---|---|---|---|
| F1 | Honeypot（低互動、隔離網路） | Future Research | — | 長 |
| F2 | Honeytoken／Honeyword | Future Research | 文獻 D4、D8 已核對 | 長 |
| F3 | Honeyfile | Future Research | 文獻 D5 內容未核對 | 長 |
| F4 | AI Synthetic Data（誘餌生成） | Future Research | 文獻 D1、D8 指出 LLM 可能混入來源資料片段 | 長 |
| F5 | Database Deception | Future Research | 文獻 D2 只完成書目查證 | 長 |
| F6 | Collaborative Honeypot | Future Research | 候選：沿用 E0 聚合「誘餌觸發次數」 | 長 |
| F7 | Privacy-preserving Deception | Future Research | — | 長 |

### G. Self-Security & Trustworthiness（系統自身安全與可信度）

| # | 項目 | 狀態 | 現況與證據 | 時程 |
|---|---|---|---|---|
| G1 | Independent Security Audit | Pending External Validation | 目前只有作者自我稽核 6 輪（`SELF_SECURITY_AUDIT.md`） | 長 |
| G2 | Continuous Threat Modeling | Implemented（人工維護） | `THREAT_MODEL.md`，每個切片更新 | — |
| G3 | Secure SDLC | Implemented（CI＋部分安全檢查）／Planned（完整 DevSecOps） | GitHub Actions CI 每次 PR／main 自動跑 lint、型別、pytest、前端與擴充功能 E2E、依賴稽核與研究凍結檢查（ADR-042、ADR-043）；npm 安裝腳本停用與 registry 簽章檢查（ADR-044）。**尚未**有 Docker image 建置驗證、SBOM（G4）、repository 秘密掃描 | 近 |
| G4 | SBOM | Planned | 未產生 | 近 |
| G5 | Signed Release | Planned | git tag 未簽章 | 近 |
| G6 | Signed Intelligence Feed | Planned | 同 A10 | 近 |
| G7 | Secrets Management | Implemented（本機 `.env`）／Planned（集中管理） | 隨機秘密、拒絕範例預設值啟動（K4） | 中 |
| G8 | Audit Log External Anchoring | Implemented | 雜湊鏈＋`audit-anchor` 寫到資料庫外；可偵測整條鏈被重寫（K6） | — |
| G9 | Fuzz Testing | Planned | — | 近 |
| G10 | Property-based Testing | Planned | 秘密分享有邊界與隨機測試，但未使用 property-based 框架 | 近 |
| G11 | Security Regression Testing | Implemented | CSP nonce、租戶隔離、權限、擴充功能 manifest 一致性與封鎖生命週期等自動化測試 | — |
| G12 | Responsible Disclosure | Planned | 尚無漏洞通報政策（SECURITY.md） | 近 |

### H. Empirical Evaluation（實證評估）

真人研究、真實企業部署與尚未公布的資料，列為未來研究，**不作為目前版本的工程驗收條件**。

| # | 項目 | 狀態 | 現況與證據 | 時程 |
|---|---|---|---|---|
| H1 | 繁中釣魚訊息獨立保留集 | Pending External Validation | 找不到可合法使用的繁中詐騙訊息全文（`DATASET_SOURCES.md`） | 中 |
| H2 | 敏感資料辨識外部資料集 | Planned | pii-bench-zh 已確認可用，尚未執行 | 近 |
| H3 | AI Skill／MCP 安全外部基準 | Planned | MCPSecBench 已確認可用，尚未執行；H4 目前為同作者合成資料 | 近 |
| H4 | AgentDojo 進階防禦研究 | Future Research | 靜態基準已做（B7） | 中 |
| H5 | 165 時間保留集評估 | Pending External Validation | 同 A2 | 近 |
| H6 | 風險排序獨立標註（H3 假說） | Pending External Validation | 需要非規則作者的標註者 | 中 |
| H7 | LLM 與規則式方法對照實驗（H1 假說） | Future Research | 需先完成 C1 | 中 |
| H8 | 非資安背景使用者可用性測試 | Pending External Validation | `USER_TEST_PLAN.md` 已寫好，**未實測** | 近 |
| H9 | 真實中小企業導入 | Pending External Validation | — | 長 |
| H10 | 真實跨組織聯防 | Pending External Validation | 同 E1 | 長 |
| H11 | 成本效益與長期防護成效（H7 假說） | Pending External Validation | 只有成本公式 | 長 |

### I. Engineering & Frontend Quality Evaluation（工程與前端品質評估）

> 2026-11-30 新增；同日完成 I1–I4 的評估（[ENGINEERING_MODERNIZATION](ENGINEERING_MODERNIZATION.md)、ADR-042）。功能凍結期間不遷移框架、不更換 linter、不重構 UI；任何結論都要先有量測與 ADR，才會進入實作。

| # | 項目 | 狀態 | 現況與評估方式 | 時程 |
|---|---|---|---|---|
| I1 | React＋Vite 與現有 Next.js 比較 | Evaluated — 保留 Next.js | localhost 量測沒有觀察到迫切的效能瓶頸（載入約 0.1 秒、建置 8 秒、RAM 87 MiB），**不代表已證明 Next.js 比 Vite 快**；遷移須重做 CSP nonce 與同源 API 代理。**未做 Vite PoC、沒有 Vite 數字**；出現具體問題時再以 I2 基準做有範圍的 PoC 並另立 ADR | — |
| I2 | 前端與容器資源量測基準 | Implemented（閒置）／Planned（負載下） | JS、image 大小、閒置 RAM、6 個路由載入時間（5 次冷快取中位數，localhost），腳本 `frontend/scripts/bench_page_load.mjs`。**負載下的 RAM／CPU 尚未量測** | 近（負載部分） |
| I3 | Oxlint／Oxfmt 與 ESLint 比較 | Evaluated — 保留 ESLint，不採用 Oxfmt | Oxlint 快約 70 倍，但 2 條現用規則不支援、React Compiler 規則判準不同，對 CI 時間沒有實質影響；Oxfmt 會產生約 2,900 行純格式變動 | — |
| I4 | GitHub Actions CI／DevSecOps | CI：Implemented；完整 DevSecOps：Planned | `.github/workflows/ci.yml`：後端、前端、擴充功能三個 job，真實執行全部通過（run 46400991298、46402517199）；最小權限、Action 釘選 SHA、不使用任何 secret、CI 專用資料庫；部分安全檢查（ruff `S`、pip-audit、npm audit、研究凍結檢查）。**尚未**有 Docker image 建置驗證、SBOM、repository 秘密掃描 | 近（其餘 DevSecOps） |
| I5 | Impeccable skill 的 UI 品質評估 | 審查與局部修正：Implemented（v0.1.3-alpha）；其餘：Planned | 已用 `pbakaus/impeccable` 的 critique／audit 完成設計審查（[UI_UX_REVIEW_2026-11-30](UI_UX_REVIEW_2026-11-30.md)）。作者核可後，在 v0.1.3-alpha 修正 P1-1～P1-4、P2-2、P2-3 與部分 P2-8，並以 axe＋五種寬度量測驗收（同文件 §6）。未修項目屬未來規劃：axe `region`／landmark、徽章對比、擴充功能 popup、P2-1、P2-4～P2-7、P3；沒有全站重新設計，也沒有真人或螢幕閱讀器測試 | 近（已完成部分）；其餘依 H8 使用者測試結果 |
| I6 | 套件管理器供應鏈安全（npm／pnpm） | Evaluated — 保留 npm 10.9 並強化（ADR-044）；pnpm 延後 | [評估](PACKAGE_MANAGER_SECURITY_EVALUATION.md)：`ignore-scripts=true`、CI／Dockerfile 斷言、`npm audit signatures`（兩個專案都是阻擋；開發機曾出現 esbuild provenance FETCH_ERROR，CI 驗證成功）。pnpm 在 hoisted 模式下的安裝政策實測都生效，但開發碟為 exFAT 時不能用 isolated；信任降級情境未實測。npm 10.9 沒有 cooldown，以 PR 流程規則替代 | 重新評估：依賴需要安裝時強制 cooldown／exotic 阻擋、離開 exFAT、或評估 npm 11/12 時 |

## 4. 已完成的開發歷程（v0.1.0-alpha、v0.1.1-alpha）

> 原 P0／P1／P2 與第二階段的切片紀錄。驗收條件見 `ACCEPTANCE.md`；測試證據見 `PROGRESS.md`。✅ 表示有測試證據。

### P0 — 可運作的 Phase 1 垂直切片

| 切片 | 內容 | 狀態 |
|---|---|---|
| S0 基礎設施 | monorepo 骨架、compose（PostgreSQL）、FastAPI `/healthz`、Next.js、Alembic、lint／format、pytest、Playwright | ✅ |
| S1 租戶・認證・資產 | Tenant／User／Membership／Asset／AuditLog；登入登出、CSRF、RBAC；資產 CRUD；demo seed | ✅ |
| S2 訊息／URL 安全＋證據核心 | 統一 Finding／Evidence／Decision；URL 特徵、繁中＋英文規則；人工決策 | ✅ |
| S3 Skill 靜態稽核 | 安全解壓（ADR-015）、提示注入、敏感路徑、外傳指令、混淆執行、未鎖版依賴；版本差異 | ✅ |
| S4 MCP 靜態稽核 | 設定輸入即遮蔽；未鎖版 `npx -y`、過寬根目錄、明文秘密、非 HTTPS、工具描述投毒 | ✅ |
| S5 程式碼掃描 | ScanJob 佇列與 worker；Gitleaks、Semgrep、OSV-Scanner、Trivy adapter；worker 容器隔離 | ✅ |
| S6 P0 收尾 | Dashboard、事件與稽核頁、設定頁、保留與刪除政策、威脅模型複審、P0 E2E | ✅ |

### P1 — 證據導向決策引擎

| 切片 | 內容 | 狀態 |
|---|---|---|
| S7 多因子序位排序 | ADR-011 規則、排序理由、需確認佇列；KEV／EPSS 以 fixture adapter 接入 | ✅ |
| S8 候選事件關聯與關聯圖 | 時間窗、資產、帳號、指標、權限；事實／推論／未知分欄 | ✅ |
| S9 AI 解釋層 | TemplateProvider；LLM 輸出驗證層與測試替身（外部 LLM 未整合） | ✅ |
| S10 安全強化 | PostgreSQL RLS、稽核雜湊鏈、依賴掃描自我檢查、CSP | ✅ |

### P2 — 隱私保護聯防研究原型

| 切片 | 內容 | 狀態 |
|---|---|---|
| S11 秘密分享函式庫 | share／reconstruct、逐份相加、邊界與隨機測試 | ✅ |
| S12 聚合服務 | 3 個 aggregator＋reconstructor、輪次、k_min、中止、重放去重 | ✅ |
| S13 聯防實驗 | 合成多企業情境；H5 效能與 H6 模擬 | ✅ |

### 第二階段（2026-11-29 起；規格 `CyberShield_AI_Phase2.md`，縮減見 `PHASE2_REVIEW.md`）

| Milestone | 內容 | 狀態 |
|---|---|---|
| M1 保存與基準 | 規格審查、回歸測試、系統自身安全基準與首批修補 | ✅ |
| M2 瀏覽器 MVP | ScamLens（手動分析）＋AI Privacy Shield＋裝置權杖回報；165 已知涉詐網域封鎖需使用者明確啟用（ADR-040，v0.1.1-alpha 修正權限） | ✅（本機載入，未上架） |
| M3 事件知識庫 | 已查證來源、案例模型、引用式檢索與範本化應變建議 | ✅ |
| M4 其他瀏覽器模組 | Web Agent Shield（偵測）、Supply Chain 捷徑、Extension Guardian（唯讀） | ✅（基本版） |
| M5 整合與 Security Lab | 瀏覽器→決策引擎→知識庫→Dashboard→聯防；三家合成企業 | ✅ |
| M6 文件與作品集 | 學習指南、未來研究、展示腳本 | ✅ |
| 發布 | v0.1.0-alpha（`590787d`，保留為歷史版本）；v0.1.1-alpha（`dc26513`，發行前驗收修正與真實 Chrome 驗收） | ✅ |

### 歷史切片的未完成項（2026-11-30 校正）

| 切片 | 原列未完成 | 目前狀態 |
|---|---|---|
| S2 | 真實威脅情資 adapter | 已有 165 涉詐網域（ADR-038）；其他來源見 A1′ |
| S5 | OSV-Scanner／Trivy 需離線漏洞庫 | 仍需管理者提供 `CS_OFFLINE_VULN_DB_DIR` |
| S9 | 外部 LLM 未整合 | 仍未整合（C1） |
| S10 | 雜湊鏈並行分叉；CSP 需 `'unsafe-inline'` | 已修正：advisory lock、外部錨定（K6）、CSP nonce（K1） |
| S12 | 無 mTLS、無每方身分、無掉線容錯 | 仍未做（E2、E3） |
| S13 | H6 為假設參數模擬 | 仍是模擬（E1、H10） |

## 5. 不做（目前範圍外）

以下若要加入，須另立 ADR 並確認授權：

- 自動執行處置（自動封鎖帳號、修改正式程式碼或設定）。例外：瀏覽器內對 165 **已知**涉詐網域的封鎖，需使用者明確啟用（ADR-040）。
- URL 實際連訪、沙箱引爆、展開短網址。
- 未經 OAuth 最小權限設計的真實 Gmail／Outlook 讀取、LINE Bot 監聽。
- Neo4j／Wazuh／MISP 整合。
- APT 偵測宣稱、「保證安全」或「取代資安專家」的宣稱。
- 在 Security Lab 以外部署誘餌或 honeypot（F 類研究只在隔離環境）。
