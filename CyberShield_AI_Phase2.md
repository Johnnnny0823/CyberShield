# CyberShield AI — 第二階段開發規格與長期研究方向

> 2026-11-29 由專案作者提供，逐字保存。審查意見與範圍調整見 `docs/PHASE2_REVIEW.md`；本檔不因審查而修改。

## 1. 專案定位與核心使命

CyberShield AI 目前定位為個人長期 Side Project、資安研究原型（Research Prototype）及資訊安全研究所申請作品集，而非已成熟的商業級資安產品。

未來希望在進入國立臺北科技大學資訊安全相關研究所後，結合指導教授的研究方向、實驗室資源及更完整的資安專業知識，持續深化本系統。

核心理念為 Cybersecurity Democratization（資安普及化）。

希望協助缺乏資安預算、專業人力及技術能力的中小企業，透過人工智慧、主動式安全稽核、證據導向風險決策、歷史案例知識庫及隱私保護協同偵測，降低資安防護的成本與專業門檻。

不以完全取代資安團隊為目標，而是減少重複性的資安作業，讓企業有限的資源集中於真正需要專業介入的高風險事件。

所有技術選型及新增功能都應服務於這項核心理念，不應為了功能數量而犧牲安全性、可維護性與研究深度。

## 2. 接續既有開發成果

請完整閱讀專案中的：

* CyberShield_AI_GOAL.md
* CyberShield_AI_Research_Foundation.md
* README.md
* ARCHITECTURE.md
* THREAT_MODEL.md
* ROADMAP.md
* PROGRESS.md
* DECISIONS.md
* LITERATURE.md
* LITERATURE_VERIFICATION.md
* EXPERIMENT_PLAN.md
* RESULTS.md
* 其他現有研究與工程文件

檢查 Git 狀態、分支、工作區、其他 session 修改及 commit a9cf69b。

先前 session 回報：

* 後端測試 100 項通過。
* Playwright E2E 9 項通過。
* 獨立測試環境與 Docker 環境均通過。
* 五個獨立容器完成安全聚合實驗。
* 聚合結果與明文真值一致。
* 14 項文獻已進行書目查證。
* 已完成競品比較。
* README 文件連結及未完成項目尚待確認。
* 部分論文數值與全文引用仍有待查證。
* H1、H3、H7 尚未完成充分的實證驗證。

上述為既有 session 回報，不得直接視為本次已重新驗證的結果。

優先保存既有成果、檢查實際功能、補齊 README、確認研究文件一致性並執行適當的 Regression Testing。

保留已完成的文獻修正，未確認的數據不得繼續當成已證實的研究結論。

不要任意重構已正常運作的功能，不要覆蓋其他 session 的修改。

## 3. 更新產品架構

CyberShield AI 維持單一主專案，包含六個核心組成：

1. CyberShield Dashboard：企業資安管理後台。
2. CyberShield Browser：Chrome 瀏覽器資安防護工具。
3. Security Scanner：原始碼、依賴套件、AI Skills 與 MCP 安全稽核。
4. Incident Intelligence：歷史資安事件及應變知識庫。
5. Security Decision Engine：證據分析、風險排序、AI 輔助決策。
6. Collaborative Defense Engine：秘密分享、加法同態、安全聚合及隱私保護企業聯防。

各子系統應優先共用既有 API、企業資產模型、租戶隔離、事件資料格式、權限及風險分析機制。

請先檢查既有架構，再決定適當的新增目錄與模組，不強制重構為新的 Monorepo。

## 4. P3：CyberShield Browser

開發一個 Chrome Extension，內部包含五個可獨立啟用及停用的防護模組，而非五個獨立 Extension。

### 4.1 ScamLens

釣魚網站與詐騙防護：

* URL 與網域風險分析。
* 仿冒品牌與登入表單辨識。
* 假投票、假購物、假客服風險提醒。
* 中文社交工程語意分析。
* DOM 特徵分析。
* 威脅情資比對。
* 可解釋的風險證據。
* 與企業 Dashboard 整合。

### 4.2 AI Privacy Shield

生成式 AI 敏感資料外洩防護：

* API Key、Token、Credentials 偵測。
* 個人識別資訊 PII 辨識。
* 企業自訂機密規則。
* 本地端資料遮罩及去識別化。
* 受支援 AI 網頁的傳送前提醒。
* 最小化的風險事件紀錄。

預設不得將原始 Prompt、個資、密碼及機密資料傳送至外部服務。

### 4.3 Agent Supply Chain Guardian

AI 工具供應鏈安全：

* GitHub Repository 靜態安全分析。
* SKILL.md 分析。
* 安裝腳本分析。
* MCP 設定與權限檢查。
* 第三方套件漏洞分析。
* 外部網路及敏感資料存取風險。
* 版本變更比較。
* 人工審查與風險報告。

優先重用現有 Security Scanner，不執行未知腳本或不可信 AI 工具。

### 4.4 Extension Guardian

瀏覽器擴充功能安全稽核：

* 已安裝 Extension 資訊。
* 權限與 Host Permissions 分析。
* 版本及權限變更提醒。
* 企業允許及限制清單。
* 風險解釋。

不得將高權限直接等同惡意程式，亦不得宣稱能完整監控其他 Extension 的內部行為。

### 4.5 Web Agent Shield

網頁 AI 安全防護：

* 不可信網頁內容辨識。
* 疑似間接提示詞注入偵測。
* 內容來源分析。
* 可疑內容證據標示。
* 風險提醒。
* 與受控 AI Agent 的安全整合介面。

普通 Chrome Extension 不具備控制所有第三方 AI Agent 的能力。執行層安全控制必須建立在具有正式權限的整合介面之上。

### 4.6 技術與開發規範

評估使用 Manifest V3、WXT、React、TypeScript、Content Scripts、Service Worker、chrome.storage、chrome.management、declarativeNetRequest、Vitest 及 Playwright。

遵循 Chrome Web Store 政策、最小權限、本地端優先、資料最小化與使用者知情同意原則。

優先完成 ScamLens 與 AI Privacy Shield 的可測試垂直切片，再實作其他模組。

## 5. P4：CyberShield Incident Intelligence

建立資安事件案例與應變知識庫，整合至既有 Security Decision Engine，而非重新建立另一套獨立平台。

### 5.1 臺灣本土資安事件來源

研究入口：

https://ipas-quiz.hiiii-lin.workers.dev/incidents

請先確認網站資料授權、使用條款、取得方式與實際資料欄位。

不得假設網站具有公開 API，也不得繞過存取限制或進行未經許可的大量擷取。

優先使用網站所連結的合法公開原始資料。

### 5.2 官方與學術資料來源

評估整合：

* 資通安全署。
* 國家資通安全研究院。
* TWCERT/CC。
* TACERT。
* 公開資訊觀測站。
* 金管會。
* NIST。
* CISA。
* MITRE ATT&CK。
* OWASP。
* CVE、CWE、EPSS、KEV、OSV。
* 已查證的學術論文。

建立 Source Adapter、資料來源登錄、發布日期、版本、來源引用及授權資訊。

### 5.3 資安案例資料模型

每筆案例應依實際可取得的資訊記錄：

* 事件日期與標題。
* 受影響組織及產業。
* 攻擊類型。
* 已確認的根本原因。
* 受影響資產。
* 營運影響。
* 相關 CVE、CWE 與 ATT&CK 技術。
* 事前預防措施。
* 事中應變措施。
* 事後復原措施。
* 證據等級。
* 來源連結。
* 查證狀態。

未知資訊不得自行補造。

明確區分歷史事件已確認的事實、官方防護建議及 AI 根據企業脈絡產生的推論。

### 5.4 RAG 架構

建立具來源可追溯性的 Retrieval-Augmented Generation 知識庫。

包含文件清洗、去重、切塊、Metadata、全文檢索、向量檢索、混合檢索、必要的重排序、來源引用及資料更新機制。

優先評估 PostgreSQL 與 pgvector，避免不必要的維運成本。

所有外部文件均視為不可信資料，禁止知識庫內容控制 Agent、覆蓋系統指令或觸發未授權操作。

證據不足時應明確表示無法確認。

### 5.5 資安應變支援

根據企業資產、風險證據、歷史案例及官方指引，提供：

* Prevention：事前預防。
* Detection and Response：事中偵測及應變。
* Recovery：事後復原。

建議措施必須具有來源依據、適用條件、風險限制及必要的人工確認。

## 6. P5：跨系統整合與隱私保護企業聯防

維持既有 Secret Sharing、Additive Homomorphism 及 Secure Aggregation 研究原型。

整合 Browser、Dashboard、Scanner、Incident Intelligence 與 Security Decision Engine。

使用統一 Security Event Schema 與 Evidence Schema。

資料流：

瀏覽器或掃描器偵測風險 → 事件標準化 → 決策引擎 → 歷史案例與官方指引檢索 → 使用者提醒 → Dashboard → 經企業授權的安全聚合 → 跨企業威脅預警。

區分企業原始資料、可共享威脅指標、秘密份額、聚合統計及預警結果。

原始敏感資料預設留在企業端。

補充秘密分享及安全聚合的正確性測試、安全假設、模數溢位、重複提交、節點離線、資料完整性、節點串通與聚合結果推論風險。

不得因聚合結果正確就宣稱協定具有完整安全保障。

不得將單機多容器原型宣稱為真實跨企業部署。

## 7. CyberShield Security Lab

建立虛擬企業資安實驗室，作為本專案的開發及研究測試環境，不另行發展為商業產品。

建立三種合成企業情境：

企業 A：電商公司，包含網站、會員資料庫、合成郵件。

企業 B：軟體開發公司，包含 Git Repository、AI Skills、MCP 設定及第三方依賴。

企業 C：一般中小企業，包含內部管理系統、合成帳號及營運資料。

使用合法授權資料、公開資料集、合成測試案例、自有資產與隔離環境。

建立正常樣本及具有標準答案的風險測試案例。

評估：

* Precision、Recall、F1-score。
* False Positive Rate。
* 偵測延遲。
* 風險排序品質。
* RAG 引用正確率及建議適用性。
* 租戶隔離。
* 資料隱私。
* 安全聚合正確性。
* 通訊與運算成本。
* 系統資源與 AI 使用成本。

所有模擬結果必須明確標示。

## 8. 紅隊評估與系統自身安全性

CyberShield AI 本身可能成為高價值的資安攻擊目標。

請優先檢查：

* Authentication 與 Authorization。
* 多租戶資料隔離。
* API 輸入驗證。
* Secrets Management。
* 第三方依賴安全。
* Extension 權限最小化。
* 不可信內容處理。
* RAG 知識庫污染防護。
* AI Prompt Injection 防護。
* 日誌敏感資訊遮罩。
* 稽核紀錄與資料保留政策。
* 聯防節點信任模型。
* 系統故障與安全降級。

針對系統自身進行合法、隔離且可重複的防禦性安全驗證。

不要將一般功能測試通過等同於資安安全性已充分證明。

## 9. 學術研究與個人學習

維護現有研究假設 H1 至 H7，記錄每項假設的驗證程度、資料限制及未來研究方向。

可利用受控測試與具標準答案的資料先完成技術層驗證。

現階段不得將真實企業部署、真人受試者研究、實際企業成本降低或真實跨組織聯防列為必要完成條件。

上述項目列為 Future Research / Pending Empirical Validation。

新增 LEARNING_GUIDE.md，讓專案開發者能夠獨立理解與解釋系統。

內容包含：

* 各核心模組的基本原理。
* 費曼技巧式解釋。
* 系統資料流程。
* 關鍵演算法。
* 數學公式與推導。
* 秘密分享、加法同態及安全聚合範例。
* 關鍵程式碼位置。
* 技術選型原因。
* 安全假設與限制。
* 自我測驗與實際操作練習。
* 可能的研究所面試問題。
* 潛在碩士論文研究方向。

學習文件必須依據實際程式碼，而不是泛用的理論介紹。

## 10. 開發與研究文件

維護既有文件，視需要新增：

* LEARNING_GUIDE.md
* BROWSER_EXTENSION_ARCHITECTURE.md
* BROWSER_EXTENSION_THREAT_MODEL.md
* BROWSER_EXTENSION_PERMISSIONS.md
* API_CONTRACT.md
* PRIVACY_POLICY.md
* INCIDENT_INTELLIGENCE.md
* DATA_SOURCE_REGISTRY.md
* DATA_GOVERNANCE.md
* RAG_ARCHITECTURE.md
* RAG_EVALUATION.md
* INCIDENT_RESPONSE_PLAYBOOK.md
* SECURITY_LAB.md
* SELF_SECURITY_AUDIT.md
* INTEGRATION_TEST_PLAN.md
* FUTURE_RESEARCH.md

每份文件應對應實際成果及研究需求，不得建立空白模板冒充完成。

禁止捏造文獻、DOI、引用、實驗數據及測試結果。

## 11. 開發優先順序

Milestone 1：保存既有成果、補齊 README、Regression Testing、確認系統自身安全基準。

Milestone 2：ScamLens 與 AI Privacy Shield 可用 MVP。

Milestone 3：建立小型、合法且已查證的資安案例知識庫，完成具有引用來源的 RAG 應變建議。

Milestone 4：評估並逐步實作另外三個 Browser 模組。

Milestone 5：跨系統整合、Security Lab 及隱私保護聯防測試。

Milestone 6：研究文件、學習教材及作品集展示準備。

每個 Milestone 必須先通過核心驗收，再擴充後續功能。

若新增功能會造成架構過度複雜、維運成本過高或影響核心安全性，應記錄原因並縮減範圍。

## 12. 自動化品質保證

每完成重要功能，執行適當的：

* Unit Testing。
* Integration Testing。
* Regression Testing。
* Playwright E2E。
* API Contract Testing。
* Extension Testing。
* Privacy Testing。
* Tenant Isolation Testing。
* Secure Aggregation Testing。
* RAG Evaluation。

不得使用空殼功能、假成功畫面或未標示模擬資料冒充完整實作。

缺少 API 金鑰、外部服務或額外授權時，使用明確標示的本地 fixture，記錄限制並完成其他獨立工作。

## 13. 本階段停止與驗收條件

現階段以可啟動、可操作、可測試、可解釋、可重複驗證及可維護的研究原型為目標。

不要求完成商業級產品。

不要求真實企業合作。

不要求招募真人受試者。

不要求驗證真實企業實際成本降低。

不要求完成真實跨組織聯防部署。

不要求所有研究假設在本階段獲得充分的實證支持。

請將上述無法在目前條件下完成的項目列入 FUTURE_RESEARCH.md，說明未來研究方法與所需資源，不應因此阻礙工程目標結束。

請交付實際可運作的成果、完整測試紀錄、研究限制、未完成清單、學習指南及清楚的後續 Roadmap。

本階段的最高優先級是系統自身安全性、既有成果穩定性、核心功能可用性及專案開發者對技術的理解能力。
