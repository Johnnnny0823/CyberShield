# 文獻清單與查證狀態（LITERATURE）

> 2026-11-28｜來源：`CyberShield_AI_Research_Foundation.md` §3。**2026-11-28 已完成第一輪網路書目查證**（R1、R4、R5、R6、R8、R9、R12、R14，詳見 [LITERATURE_VERIFICATION.md](LITERATURE_VERIFICATION.md)）；只核對書目與摘要，**未讀全文**，因此沒有條目達到 ✅。「RF 自述」欄引自原文件。
> 查證狀態：⬜ 未查證｜🟨 部分（僅書目）｜✅ 已核對書目＋全文要點｜❌ 查無或資訊不符
> 規則：未達 ✅ 的條目在企劃書中只能作背景引用，不得引用其具體數字作為本系統依據；禁止補填未查證的作者或頁碼。

| 編號 | 文獻（簡稱） | 類型 | 系統用途 | RF 自述 | 待查事項 | 狀態 |
|---|---|---|---|---|---|---|
| R1 | Rombaldo Junior, Becker, Johnson — *Unaware, Unfunded, Untrained and Unsupported* (arXiv 2309.17186; J. Cybersecurity) | 期刊 SLR | 問題背景 | 頁面存取受限，依摘要整理 | **納入研究數不一致（RF 53 vs 摘要 132）**；正式出版頁未確認 | 🟨 |
| R2 | Heidt, Gerlach, Buxmann (2019), ISF 21 | 期刊 | 問題背景 | 已列書目 | DOI 與頁碼核對 | 🟨 |
| R3 | NIST SP 1300 CSF 2.0 Small Business Quick-Start | 官方指南 | 功能對應 | 已列 DOI | 版本與 DOI 有效性 | 🟨 |
| R4 | Edelman, Bono, Peng, Rodriguez, Ho (2024) Copilot for Security RCT, SSRN 4648700 | 工作論文 | H1 對照設計參考 | 非已確認同儕審查；利益關係 | 已查：仍為工作論文，作者皆為 Microsoft | 🟨 |
| R5 | Safi & Singh (2023) Phishing website detection SLR, JKSU-CIS 35(2):590–611 | 期刊 SLR | F2 方法依據 | 作者未列 | 已補作者卷期；全文未讀 | 🟨 |
| R6 | Salloum, Gaber, Vadera, Shaalan (2022) Phishing email NLP SLR, IEEE Access 10:65703–65727 | 期刊 SLR | F2 方法依據 | 作者未列 | 已補作者卷期；全文未讀 | 🟨 |
| R7 | Pearce et al. (2022) Asleep at the Keyboard, IEEE S&P | 會議 | F5 動機 | 早期模型 | DOI 核對 | 🟨 |
| R8 | Debenedetti, Zhang, Balunović, Beurer-Kellner, Fischer, Tramèr — AgentDojo, NeurIPS 2024 D&B | 會議 | F3/F8 安全評估方法 | 97 任務、629 測試案例 | 已查：作者與數字一致 | 🟨 |
| R9 | Mokry, Slife, Bishop et al. (2021) IEEE BigData pp. 3324–3333 | 會議 | F9 核心相關研究 | 僅核對書目，未重現 | 已查：其方法為加法分享的**分群**（skPrototypes），與本專案的計數加總不同 | 🟨 |
| R10 | Shamir (1979) CACM 22(11) | 期刊 | F9 理論 | — | — | 🟨 |
| R11 | Bonawitz et al. (2017) ACM CCS | 會議 | F9 理論 | 原文為 ML | 作者全名 | 🟨 |
| R12 | NSA AISC (2026-05-20) CSI *MCP: Security Design Considerations for AI-Driven Automation*, U/OO/6030316-26 v1.0 | 官方指引 | F4 規則依據 | 非論文 | 已查：日期、名稱、連結；完整 PDF 未逐段核對 | 🟨 |
| R13 | OWASP MCP Security Cheat Sheet | 社群指南 | F3/F4 規則依據 | 非論文 | 取用日期與版本 | ⬜ |
| R14 | Jacobs, Romanosky, Edwards, Roytman, Adjerid — EPSS (arXiv 1908.04856) | 期刊 | F6 對照基準 | AUC 0.838 | **Digital Threats 正式版與 AUC 0.838 皆未能確認，暫不得引用此數字** | 🟨 |
| — | 競賽作品「可抵禦進階持續性攻擊的協同入侵偵測系統」 | 未取得 | — | 未取得原文 | 取得原文前不得引用 | ❌ |

## 待補文獻方向（RF §4 要求，尚未檢索）

競品與既有平台比較：AI SOC、MDR、SIEM/SOAR、MISP、Agent security gateway、CIDS 相關研究。**在完成比較前不得宣稱創新性或「市場上沒有類似產品」。**
