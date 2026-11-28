# 文獻清單與查證狀態（LITERATURE）

> 2026-11-28｜來源：`CyberShield_AI_Research_Foundation.md` §3。**2026-11-28 已完成第一輪網路書目查證**（R1–R14 全部，詳見 [LITERATURE_VERIFICATION.md](LITERATURE_VERIFICATION.md)）；只核對書目與摘要，**未讀全文**，因此沒有條目達到 ✅。「RF 自述」欄引自原文件。
> 查證狀態：⬜ 未查證｜🟨 部分（僅書目）｜✅ 已核對書目＋全文要點｜❌ 查無或資訊不符
> 規則：未達 ✅ 的條目在企劃書中只能作背景引用，不得引用其具體數字作為本系統依據；禁止補填未查證的作者或頁碼。

| 編號 | 文獻（簡稱） | 類型 | 系統用途 | RF 自述 | 待查事項 | 狀態 |
|---|---|---|---|---|---|---|
| R1 | Rombaldo Junior, Becker, Johnson — *Unaware, Unfunded, Untrained and Unsupported* (arXiv 2309.17186; J. Cybersecurity) | 期刊 SLR | 問題背景 | 頁面存取受限，依摘要整理 | 全文已核對：**納入 132 篇（RF 的 53 篇有誤）**；正式出版頁未確認 | 🟨 |
| R2 | Heidt, Gerlach, Buxmann (2019), ISF 21(6):1285–1305 | 期刊 | 問題背景 | 已列書目 | 已查：DOI、卷期、頁碼一致 | 🟨 |
| R3 | NIST SP 1300 CSF 2.0 Small Business Quick-Start (2024-02) | 官方指南 | 功能對應 | 已列 DOI | 已查：DOI 有效、版本 2024-02 | 🟨 |
| R4 | Edelman, Bono, Peng, Rodriguez, Ho (2024) Copilot for Security RCT, SSRN 4648700 | 工作論文 | H1 對照設計參考 | 非已確認同儕審查；利益關係 | 已查：仍為工作論文，作者皆為 Microsoft | 🟨 |
| R5 | Safi & Singh (2023) Phishing website detection SLR, JKSU-CIS 35(2):590–611 | 期刊 SLR | F2 方法依據 | 作者未列 | 已補作者卷期；全文未讀 | 🟨 |
| R6 | Salloum, Gaber, Vadera, Shaalan (2022) Phishing email NLP SLR, IEEE Access 10:65703–65727 | 期刊 SLR | F2 方法依據 | 作者未列 | 已補作者卷期；全文未讀 | 🟨 |
| R7 | Pearce, Ahmad, Tan, Dolan-Gavitt, Karri (2022) Asleep at the Keyboard | 會議 | F5 動機 | 早期模型 | 已查：作者、約 40% 有弱點；**IEEE S&P DOI 未直接確認**（另有 CACM 版） | 🟨 |
| R8 | Debenedetti, Zhang, Balunović, Beurer-Kellner, Fischer, Tramèr — AgentDojo, NeurIPS 2024 D&B | 會議 | F3/F8 安全評估方法 | 97 任務、629 測試案例 | 已查：作者與數字一致 | 🟨 |
| R9 | Mokry, Slife, Bishop et al. (2021) IEEE BigData pp. 3324–3333 | 會議 | F9 核心相關研究 | 僅核對書目，未重現 | 已查：其方法為加法分享的**分群**（skPrototypes），與本專案的計數加總不同 | 🟨 |
| R10 | Shamir (1979) CACM 22(11):612–613 | 期刊 | F9 理論 | — | 已查：書目與 DOI 一致 | 🟨 |
| R11 | Bonawitz, Ivanov, Kreuter, Marcedone, McMahan, Patel, Ramage, Segal, Seth (2017) ACM CCS pp. 1175–1191 | 會議 | F9 理論 | 原文為 ML | 已查：作者全名；該協定容忍掉線、本專案未做到 | 🟨 |
| R12 | NSA AISC (2026-05-20) CSI *MCP: Security Design Considerations for AI-Driven Automation*, U/OO/6030316-26 v1.0 | 官方指引 | F4 規則依據 | 非論文 | 已查：日期、名稱、連結；完整 PDF 未逐段核對 | 🟨 |
| R13 | OWASP MCP Security Cheat Sheet（取用 2026-11-28） | 社群指南 | F3/F4 規則依據 | 非論文 | 已查：存在；持續更新文件，另有 OWASP MCP Top 10 | 🟨 |
| R14 | Jacobs, Romanosky, Edwards, Roytman, Adjerid — EPSS (arXiv 1908.04856) | 期刊 | F6 對照基準 | AUC 0.838 | arXiv 版全文無 0.838；Digital Threats 正式版未取得，**不得引用此數字** | 🟨 |
| — | 競賽作品「可抵禦進階持續性攻擊的協同入侵偵測系統」 | 未取得 | — | 未取得原文 | 取得原文前不得引用 | ❌ |

## 競品與既有平台（RF §4）

已完成第一輪比較，見 [COMPETITIVE_LANDSCAPE.md](COMPETITIVE_LANDSCAPE.md)：Wazuh、MISP、AI SOC／MDR、mcp-scan 等 MCP 掃描器、隱私保護 CTI／CIDS 研究。**結論：各功能均有既有對應物，不得宣稱創新性或「市場上沒有類似產品」。**
