# 競品與既有平台比較（COMPETITIVE_LANDSCAPE）

> 2026-11-28｜依 RF §4 要求。方法：網路檢索（搜尋引擎結果與官方／學術頁面摘要），**未實際安裝或試用下列產品**，功能描述以其公開說明為準。市場數字來自研究機構或廠商，定義不一，只作背景。
> 結論先講：**本專案的各項功能都已有成熟的開源或商業對應物，不能宣稱「市場或學界沒有類似產品」**。可主張的差異是「把這些來源的證據放進同一個以資產為中心、可解釋、低維運的決策流程，並探索隱私保護的跨企業統計」——而這項主張本身仍待 H3/H6 等實驗驗證。

## 1. 逐類比較

| 類別 | 代表方案（例） | 它們做得到、本專案沒有的 | 本專案的定位／差異（待驗證） |
|---|---|---|---|
| 開源 SIEM／XDR | **Wazuh**（開源；SIEM＋XDR、日誌分析、入侵偵測、檔案完整性監控、弱點評估、合規） | 端點代理程式、即時日誌與行為偵測、24/7 監控基礎、成熟社群。使用者評價指出需投入大量時間調校。 | 本專案**沒有**端點代理與即時監控；聚焦「事前」檢查（訊息、Skill/MCP、程式碼）與決策排序。可視為互補，未來可把 Wazuh 告警作為另一個證據來源。 |
| 威脅情資分享 | **MISP**（CIRCL；開源，實例間自動同步事件與指標，以分享群組控制範圍） | 成熟的 IOC 格式與社群、實務上的跨組織分享。 | MISP 分享的是**指標本身**（可見）；本專案原型只分享**類別計數的秘密份額**，聚合方看不到單一企業的數值。代價是資訊量少很多（只有總和），且仍是單機模擬。 |
| AI SOC／AI 驅動 MDR | 多家商業廠商（市場文件把趨勢描述為「agentic AI＋人工監督」的 AI-native MDR；SMB 重視可預期定價與快速部署） | 7×24 人員或代管服務、大規模遙測、事件處置。 | 本專案**不是** MDR／SOC 替代品（README 已聲明）。差異在於：AI 只負責解釋，判斷來自確定性規則與證據，且可自架、預設不外送資料。是否真的降低工時（H1）尚未驗證。 |
| MCP／AI 工具安全掃描 | **mcp-scan**（Invariant Labs／Snyk；靜態掃描＋即時代理，偵測提示注入、工具投毒、toxic flows、rug pull）；其他開源：mcpscan-cli、mcp-audit、mcp-safeguard、trustmcp（輸出 SARIF）、Tencent AI-Infra-Guard | 即時代理模式（看得到實際工具流量）、rug-pull（版本間描述變更）偵測、更大的規則庫；已有學術論文以 120 個惡意 MCP 伺服器評估 mcp-scan 與 AI-Infra-Guard。 | 本專案的 MCP/Skill 稽核**只做靜態**、規則較少，評估資料為自寫（H4 偏樂觀）。差異只在於結果進入統一的 Finding/Evidence、資產排序與人工審核流程。**建議**：未來把 mcp-scan 等工具做成 adapter（同 Semgrep/Gitleaks 的做法），並以上述學術基準重新評估 H4。 |
| 隱私保護協同偵測／情資分享（學術） | EPFL／Tune Insight（2022）：隱私增強技術＋聯邦處理的 CTI 平台，只輸出全域洞察；KU Leuven：以私密圖交集做跨組織威脅事件關聯；TU Delft 論文：私密集合交集（PSI）偵測共同攻擊活動；Leiden 論文：以 MPC 做協同弱點評估（小規模概念驗證）；R9：加法分享＋差分隱私的分群式 CIDS；R11：容忍掉線的安全聚合 | 更強的運算能力（交集、分群、模型）、部分有正式安全證明或差分隱私、掉線容錯。 | 本專案只做**計數加總**，n-of-n、不容忍掉線、無差分隱私、無惡意安全性——比上述研究**簡單很多**。可主張的只有：低門檻、可在中小企業環境重現的最小原型，以及對「總和本身會洩漏」的明確限制說明。 |

## 2. 對研究主張的影響

1. **不主張創新性或「市場空白」**。RF §4 的「建議核心貢獻」（以資產與來源證據為中心的排序＋隱私保護統計）只能作為待驗證的設計主張。
2. **H3（證據排序優於 CVSS/EPSS）** 是最能區分本專案與現有工具的假設，但需要獨立人工排序真值，目前未驗證。
3. **H4** 應改用公開的第三方基準（如上述 120 個惡意 MCP 伺服器的評估集，若授權允許）與 mcp-scan 對照，而不是只用自寫 fixture。
4. **P2 聯防** 若要進一步研究，優先補：門檻式分享與掉線容錯（參考 R11）、差分隱私（參考 R9，需先定義鄰接關係與隱私預算）、PSI 類的指標交集（參考 KU Leuven／TU Delft）。

## 3. 來源

- Wazuh：[官網](https://wazuh.com)、[平台說明](https://wazuh.com/platform/)、[BleepingComputer：SME 如何使用 Wazuh](https://www.bleepingcomputer.com/news/security/how-smes-can-use-wazuh-to-improve-cybersecurity/)、[G2 評價](https://www.g2.com/products/wazuh/reviews)
- MISP：[CIRCL](https://circl.lu/misp)、[功能說明](https://misp-project.org/features/)、[GitHub](https://github.com/MISP/MISP)
- AI SOC／MDR：[Gartner 摘要](https://www.gartner.com/en/documents/8566173)、[MarketsandMarkets](https://www.marketsandmarkets.com/Market-Reports/ai-security-operations-center-soc-market-198062608.html)、[Software Analyst：AISOC for MDR](https://softwareanalyst.substack.com/p/aisoc-for-mdr-the-structural-evolution)（多數排名文章為廠商撰寫，未採用）
- MCP 掃描：[mcp-scan（PyPI）](https://pypi.org/project/mcp-scan/0.3.36/)、[Snyk：偵測工具投毒](https://labs.snyk.io/resources/detect-tool-poisoning-mcp-server-security/)、[mcpscan-cli](https://pypi.org/project/mcpscan-cli/)、[trustmcp](https://pypi.org/project/trustmcp/)、[When MCP Servers Attack（arXiv 2509.24272）](https://arxiv.org/pdf/2509.24272)
- 隱私保護協同偵測：[EPFL/Tune Insight（arXiv 2209.02676）](https://arxiv.org/abs/2209.02676?context=cs)、[KU Leuven](https://lirias.kuleuven.be/retrieve/727746)、[TU Delft 論文](https://repository.tudelft.nl/file/File_6b8aabdb-f716-4288-a28e-1eb65c7e41bf)、[Leiden 論文](https://theses.liacs.nl/pdf/2025-2026-CordovaNiewoldRRafael.pdf)
