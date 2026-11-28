# CyberShield AI：研究理念、文獻依據與驗證計畫

> 版本 1.0｜2026-11-28｜繁體中文｜供專題企劃、研究所書審及 Claude Code 開發參考。
> 本文件為初步敘述性文獻整理，非完整系統性文獻回顧。以出版者摘要、書目與官方指南查核；未逐篇完成全文評讀。所有系統成效均待實驗，不得當作既有成果。

## 1. 研究名稱與使命

**CyberShield AI — 基於多來源風險感知與隱私保護協同偵測之中小企業主動式資安防禦系統**

英文：CyberShield AI: Proactive Cyber Defense for SMEs through Multi-source Risk Assessment and Privacy-Preserving Collaborative Detection.

核心理念：資安普及化（Cybersecurity Democratization）。讓資安不再只是大型企業能負擔的資源。

中小企業受限於預算、人力、資安素養及維運能力，難以持續辨識與處理企業資訊系統、電子郵件、通訊連結、軟體供應鏈及 AI 工具的安全風險。[R1–R3] 本研究旨在建構低門檻、可解釋且以證據為基礎的資安決策支援平台，將自動化檢測結果轉化為企業管理者能理解的風險、處理優先順序與具體防護建議。系統不以取代全部資安專家為目的，而以降低重複性工作、縮短處理時間及合理分配有限資安資源為目標。

系統整合釣魚郵件及 LINE 主動轉傳訊息、URL 靜態特徵、授權程式碼掃描、第三方套件、AI Skills 與 MCP 安全稽核，透過統一事件模型與企業資產脈絡，評估不同來源風險。規劃以加法秘密分享及安全聚合實現跨企業威脅統計，讓參與企業無需向中央交付原始日誌或客戶資料，即可在明確安全假設下共享統計型預警能力。[R9–R11]

### 核心目標

1. 降低資安導入與日常維運成本，改善專業知識門檻。
2. 將防護時點提前到安裝工具、開啟連結及部署程式之前。
3. 以多來源證據與資產脈絡改善風險排序，而非單靠 AI 判斷。
4. 保留人工審核、可追溯證據及不確定性標記。
5. 建立隱私保護型企業聯防的研究原型，驗證其正確性、偵測效益與額外成本。

## 2. 文獻證據矩陣

| 研究主張 | 文獻 | 文獻支持範圍 | 尚待驗證 |
|---|---|---|---|
| 中小企業缺乏資安資源 | R1、R2、R3 | 資源、認知、技能與投資落差；官方小企業風險管理指南 | 台灣目標企業的需求及付費意願 |
| AI 可協助降低工作負擔 | R4 | 特定商業資安工具的隨機對照研究報告指出速度與準確度改善 | 本系統工時、成本與誤判是否改善 |
| 多訊號釣魚偵測有研究基礎 | R5、R6 | URL、內容、規則、ML/NLP 等方法已有研究 | 繁中、LINE、未知網域的泛化能力 |
| AI 生成程式碼仍需稽核 | R7 | 特定早期 Copilot 生成程式碼存在弱點 | 現代模型、企業實際程式與修補成效 |
| Agent 工具需要安全控制 | R8、R12、R13 | 外部資料注入風險、MCP 安全設計 | Skill/MCP 靜態稽核覆蓋率與誤報率 |
| 漏洞排序不能只看嚴重度 | R14 | 資料驅動的漏洞利用預測 | 加入企業資產與證據後的排序提升 |
| 聯防可使用隱私保護技術 | R9、R10、R11 | 協同 IDS、秘密分享與安全聚合的研究基礎 | 本協定的安全假設、效能及跨企業偵測效益 |

## 3. 參考文獻與閱讀筆記

以下 R 編號供企劃及程式規格引用。未核實作者的項目以完整題名、出版來源、年份及 DOI/連結識別，正式投稿前補齊作者、卷期、頁碼。所有連結為本次檢索所得；不代表已取得全文。

### R1 — 中小企業資安系統性文獻回顧（優先閱讀）
*Unaware, unfunded, untrained, and unsupported: a systematic review of cybersecurity in small and medium enterprises*. Journal of Cybersecurity, 2026. https://academic.oup.com/cybersecurity/article/12/1/tyag030/8903909

研究歸納資安認知、資源與素養障礙；53 篇納入研究討論資源限制及投資不足。支持問題背景，不代表台灣企業的精確盛行率。此次完整頁面存取受限，依出版者索引摘要及可見段落整理。

### R2 — 資安投資落差
Heidt, M., Gerlach, J. P., & Buxmann, P. (2019). *Investigating the Security Divide between SME and Large Companies: How SME Characteristics Influence Organizational IT Security Investments*. Information Systems Frontiers, 21, 1285–1305. https://doi.org/10.1007/s10796-019-09959-1

支持以企業規模、資源限制與組織特性作為需求設計背景；不可據此直接估算本產品節省金額。

### R3 — 官方框架（非論文）
NIST. (2024). *NIST Cybersecurity Framework 2.0: Small Business Quick-Start Guide*. SP 1300. https://doi.org/10.6028/NIST.SP.1300

適用於資安計畫有限或尚未建立的小型組織。以 Govern、Identify、Protect、Detect、Respond、Recover 六類能力規劃產品，並明確記錄未涵蓋的能力，不宣稱符合或通過認證。

### R4 — AI 資安輔助效率（研究報告，非已確認同儕審查論文）
Edelman, B. G., Bono, J., Peng, S., Rodriguez, R., & Ho, S. (2024). *Randomized Controlled Trials for Microsoft Copilot for Security*. SSRN. https://papers.ssrn.com/sol3/papers.cfm?abstract_id=4648700

提供 AI 輔助資安作業速度及準確度改善的實驗參考。特定產品研究可能存在外部效度與利益關係限制，不能外推到所有模型或企業。本研究應獨立比較人工、傳統工具與 AI 輔助組。

### R5 — 釣魚網站偵測
*A systematic literature review on phishing website detection techniques*. Journal of King Saud University – Computer and Information Sciences, 2023. https://doi.org/10.1016/j.jksuci.2023.01.004

比較清單、視覺相似度、規則、機器學習與深度學習等方向。支持多訊號偵測，不代表任何組合一定優於單一方法。

### R6 — 釣魚郵件 NLP
*A Systematic Literature Review on Phishing Email Detection Using Natural Language Processing Techniques*. IEEE Access, 2022. https://doi.org/10.1109/ACCESS.2022.3183083

支持郵件語意特徵與分類模型研究。繁體中文及 LINE 情境應另外驗證，避免語言與通訊渠道的分布差異。

### R7 — AI 生成程式碼安全
Pearce, H., Ahmad, B., Tan, B., Dolan-Gavitt, B., & Karri, R. (2022). *Asleep at the Keyboard? Assessing the Security of GitHub Copilot’s Code Contributions*. IEEE Symposium on Security and Privacy. https://doi.org/10.1109/SP46214.2022.9833571

支持 AI 輔助開發需要獨立安全檢測與人工審核。研究使用當時的模型，不能作為 2026 年模型的漏洞比例估計。

### R8 — Agent 安全測試
*AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents*. NeurIPS, 2024. https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html

包含 97 個任務、629 個安全測試案例。支持不可信工具回傳與外部內容的安全評估，並同時衡量正常任務完成率。不是直接證明 Skill 掃描器有效的論文。

### R9 — 隱私保護協同 IDS（核心研究）
Mokry, L., Slife, P., Bishop, P., Quiroz, J., Guzzi, C., Chen, Z., Crainiceanu, A., & Needham, D. (2021). *Efficient and Privacy-Preserving Collaborative Intrusion Detection Using Additive Secret Sharing and Differential Privacy*. IEEE International Conference on Big Data. https://doi.org/10.1109/BigData52589.2021.9671428

作者公開版本：https://userpages.umbc.edu/~zhchen/papers/Efficient_and_Privacy-Preserving_Collaborative_Intrusion_Detection_Using_Additive_Secret_Sharing_and_Differential_Privacy.pdf

此文與企業聯防最直接相關，支持加法秘密分享及差分隱私在協同 IDS 的研究方向。此次只核對書目及索引資訊，尚未重現演算法、實驗或安全證明。不得宣稱本研究的簡化統計協定等同於該文方法或具備差分隱私。

### R10 — 秘密分享經典理論
Shamir, A. (1979). *How to Share a Secret*. Communications of the ACM, 22(11), 612–613. https://doi.org/10.1145/359168.359176

提供門檻式秘密分享的經典多項式方法；與簡單 n-of-n 加法分享不同，不可混用兩者安全性及容錯特性。

### R11 — 安全聚合經典研究
Bonawitz et al. (2017). *Practical Secure Aggregation for Privacy-Preserving Machine Learning*. ACM CCS. https://doi.org/10.1145/3133956.3133982

支持在不直接取得個別輸入下計算向量總和的研究方法；原文應用為機器學習，轉用資安事件統計仍需獨立驗證。

### R12 — MCP 官方安全指引（非論文）
NSA. (2026). *Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation*. https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4496698/nsa-releases-security-design-considerations-for-ai-driven-automation-leveraging/

作為 MCP 安全稽核需求參考；不是檢測工具成效證明。

### R13 — OWASP 安全指南（非論文）
OWASP. *MCP Security Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html

作為權限、信任邊界與執行控制的工程設計依據。Skill 稽核是延伸應用，應獨立建立評估資料集。

### R14 — 漏洞利用預測
Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I., & Roytman, M. (2021). *Exploit Prediction Scoring System (EPSS)*. https://doi.org/10.1145/3436242

原始研究報告 ROC AUC 0.838；這是特定研究中的漏洞利用預測表現，不是本系統的偵測率。EPSS 不能代替企業暴露程度、資產重要性或已知遭利用的證據。

## 4. 研究缺口與差異化（候選，非已證明原創）

既有文獻分別提供中小企業資安需求、釣魚分類、Agent 安全、漏洞排序及安全聚合的研究基礎。本專題擬研究這些能力能否在低維運成本的企業場景中形成共同的決策流程，而不是把工具拼成一個 Dashboard 即視為創新。需補做競品、論文與既有開源平台比較，尤其是 AI SOC、MDR、SIEM/SOAR、MISP、Agent Security Gateway、CIDS。尚不能宣稱市場或學界沒有相似產品。

建議核心貢獻：以企業資產及來源證據為中心的風險優先排序，搭配隱私保護威脅統計；釣魚、程式碼、Skills/MCP 是驗證核心方法的場景，而不是各自獨立的研究主題。

## 5. 系統架構及實作原則

```mermaid
flowchart TD
 A[授權的訊息、URL、程式碼、Skill、MCP 設定] --> B[本地靜態檢查及掃描器]
 B --> C[標準化事件與證據]
 C --> D[企業資產關聯及風險排序]
 D --> E[AI 解釋與人工審核]
 C --> F[本地威脅計數向量]
 F --> G[秘密分享與聚合節點]
 G --> H[跨企業統計預警]
 H --> D
```

- P0：企業租戶隔離、資產管理、URL/訊息靜態分析、授權原始碼與 Skill/MCP 靜態稽核、證據報告。
- P1：資產及事件關聯、可解釋排序、人工核准與稽核紀錄。
- P2：模擬三間企業的安全聚合及聯防實驗。
- LINE 採主動轉傳，不假設能監控全部私人訊息；郵件接入須經授權且最小權限。
- AI 不執行不可信內容，不自動點擊可疑 URL，不將機密內容直接傳給模型，不進行未授權掃描。
- 前端 Next.js/TypeScript、後端 FastAPI、PostgreSQL、掃描器 adapter、Docker Compose、Pytest/Playwright；沿用現有 GOAL 文件，技術選型以實測部署成本為準。

## 6. 數學與安全性研究

令企業 i 的本地威脅計數向量為 x_i，選定模數 q，大於各維度可能的真實總計數。選取 m 個彼此獨立的聚合節點。每個向量維度以密碼學安全均勻亂數產生 m-1 個份額，最後一份為 x_i 減去其他份額總和後取模 q。

$$s_{i,m}=(x_i-\sum_{j=1}^{m-1}s_{i,j})\bmod q$$

各節點僅計算自己的份額總和：

$$a_j=\sum_i s_{i,j}\bmod q$$

中央僅接收各節點聚合值：

$$\sum_j a_j\bmod q=\sum_i x_i\bmod q$$

正確性來自模加法的線性性。若至少一份獨立均勻的份額未被觀察，單個輸入的其餘份額本身不揭露秘密；但公開的總和仍可能洩漏資訊，尤其在參與者很少、其他輸入已知或多輪差分查詢時。

威脅模型：初期採誠實但好奇、聚合節點不全部串通的假設；所有節點可用、通訊經認證與加密。三個容器部署在同一台主機只代表模擬，不能宣稱具有獨立信任域。一般加法分享無法單獨防止惡意輸入、資料投毒、重放、掉線或串通；需評估參與門檻、查詢限制、驗證及進階協定。差分隱私是另需定義鄰接關係與隱私預算的技術，不可只因採秘密分享即宣稱具有差分隱私。

威脅指標必須先有一致事件分類、時間區間及公開或經授權的指標字典。加總不能直接完成任意 IP/網域私密交集或圖譜計算。APT 是長期、多階段的威脅，單純計數不可證明 APT 偵測有效；若要加入 APT 主張，需要時間序列、關聯證據及相應資料集。正式競賽作品「可抵禦進階持續性攻擊的協同入侵偵測系統」的完整論文與協定尚未取得，不能聲稱已重現該作品。

## 7. 研究問題、假設與驗證設計

| 編號 | 可檢驗假設（尚未證實） | 對照與指標 |
|---|---|---|
| H1 | AI 輔助降低日常資安判讀時間 | 同一批事件：人工/工具原始報告 vs AI 證據報告；工時、準確度、誤判 |
| H2 | 多訊號分析改善釣魚辨識 | 黑名單、語意模型、組合方法；Precision、Recall、F1、誤報 |
| H3 | 加入資產與威脅證據提升修補優先排序 | CVSS-only、EPSS-only、證據排序；Precision@k、Recall@k、NDCG（需獨立標註） |
| H4 | 靜態稽核可辨識部分 AI 工具風險 | 合成安全/不安全設定與測試 fixture；各風險類別召回率、誤報率、延遲 |
| H5 | 秘密分享聚合與明文加總結果一致 | 隨機向量、邊界值、不同節點數；正確率、CPU、記憶體、通訊量、延遲 |
| H6 | 聯防比單企業偵測更早辨識共同威脅 | 本地、明文聯防、安全聚合聯防；MTTD、F1、額外成本、誤報 |
| H7 | 企業日常資安總成本有下降潛力 | 同等工作量及品質下的基準成本 vs 導入後成本；工時及總持有成本 |

### 實驗規範

- 釣魚資料可考慮合法取得的公開資料集及自建繁中合成訊息；保留來源、授權、時間與版本，禁止訪問未授權可疑網址。
- 程式碼使用自有測試專案及安全測試 fixture；掃描結果由獨立人工標註驗證。AI 生成的標註不能直接視為真值。
- 訓練及測試採時間、網域或事件活動分組切分，避免近重複資料外洩；各渠道分開報告。
- 對照組保持相同資料、硬體、模型版本及任務，記錄模型參數、工具版本與隨機種子（安全亂數不得固定用於正式協定）。
- 報告樣本數、混淆矩陣、平均及中位數、適用時的信賴區間與統計檢定；不要事後挑選有利指標。
- AI 防護同時衡量正常任務完成率及阻擋率；缺少證據的事件應標示未知。
- 成本模型：原成本=人工工時×完整人力費率+原工具及外包成本；新成本=剩餘工時×費率+工具/API/運算+部署攤提+教育訓練+誤報與外部支援成本。淨節省=原成本−新成本；避免重複計算。
- 未招募真實企業前，成本與使用者效益只能稱模擬或實驗室結果。若招募企業，須取得同意、最小化蒐集、匿名化紀錄並確認相關倫理及法規要求。

## 8. NIST CSF 2.0 對應

| 功能 | 系統對應 | 限制 |
|---|---|---|
| Govern | 租戶、權限、政策、稽核 | 非完整資安治理 |
| Identify | 資產、依賴、風險清單 | 授權資產才有覆蓋 |
| Protect | 事前稽核、修補建議 | 不保證阻止全部攻擊 |
| Detect | 靜態分析、告警、聯防統計 | 非完整全天候監控 |
| Respond | 人工審查與應變建議 | 不自動執行高風險處置 |
| Recover | 復原建議與事件紀錄（後續） | 不提供完整災難復原服務 |

## 9. Claude Code 開發交接要求

本文件補充 CyberShield_AI_GOAL.md，不取代其授權與測試規範。每個功能需對應一個研究問題、文獻編號、資料來源及可執行測試。新增 docs/LITERATURE.md、docs/EXPERIMENT_PLAN.md、docs/THREAT_MODEL.md、docs/RESULTS.md；區分設計、模擬、實測與尚未完成。若外部整合未配置，只能使用明確標示 fixture，不冒充真實結果。所有安全測試限自有、明確授權或隔離合成環境。不得捏造引文、實驗數據或研究新穎性。

## 10. 可直接用於企劃書的研究動機

中小企業在資安投資、人力資源及專業能力方面面臨結構性限制[R1–R3]，而企業導入 AI 輔助開發與工具代理人後，也需管理程式碼弱點及不可信外部內容帶來的風險[R7–R8]。因此，本研究擬整合主動式安全稽核、多來源證據關聯與 AI 決策支援，降低資安資訊的理解與處理負擔，並以加法秘密分享探索跨企業威脅統計的隱私保護機制[R9–R11]。研究將透過對照實驗評估偵測品質、風險排序、人工處理時間、系統成本及安全聚合的正確性與通訊成本，以驗證其對資源有限企業的實際適用性。

**研究願景：讓資料保持私密，讓防禦不再孤立。**
