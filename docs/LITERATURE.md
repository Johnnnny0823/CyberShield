# 文獻清單與查證狀態（LITERATURE）

> 2026-11-28 建立、**2026-11-29 第四輪全文核對**｜來源：`CyberShield_AI_Research_Foundation.md` §3。R1–R14 全部完成書目查證；其中 10 篇已取得開放全文（或正式版摘要）並逐字核對 RF 引用的要點，達到 ✅；4 篇因付費牆、人機驗證或網站阻擋仍為 🟨（詳見 [LITERATURE_VERIFICATION.md](LITERATURE_VERIFICATION.md) 第四輪）。「RF 自述」欄引自原文件。
> 查證狀態：⬜ 未查證｜🟨 部分（僅書目）｜✅ 已核對書目＋全文要點｜❌ 查無或資訊不符
> 規則：未達 ✅ 的條目在企劃書中只能作背景引用，不得引用其具體數字作為本系統依據；禁止補填未查證的作者或頁碼。

| 編號 | 文獻（簡稱） | 類型 | 系統用途 | RF 自述 | 核對結果 | 狀態 |
|---|---|---|---|---|---|---|
| R1 | Rombaldo Junior, Becker, Johnson (2026) *Unaware, unfunded, untrained, and unsupported*, J. Cybersecurity 12(1), DOI 10.1093/cybsec/tyag030 | 期刊 SLR | 問題背景 | 53 篇納入研究討論資源限制及投資不足 | 正式版書目經 Crossref 確認；arXiv v2 全文：共納入 132 篇，其中「53 studies discussed under-investment and resource constraints」——**RF 的 53 正確**（先前判定有誤是我們的錯） | ✅ |
| R2 | Heidt, Gerlach, Buxmann (2019), ISF 21(6):1285–1305 | 期刊 | 問題背景 | 已列書目 | 書目一致；出版者摘要：結構化文獻回顧＋25 位專家訪談、SME 常缺專業人力與 IT 預算規劃；**全文需付費，未讀** | 🟨 |
| R3 | NIST SP 1300 CSF 2.0 Small Business Quick-Start (2024-02) | 官方指南 | 功能對應 | 小型組織、六大功能 | 全文：對象為「modest or no cybersecurity plans」的中小企業；六項 Function；是 CSF 的補充、不取代 CSF | ✅ |
| R4 | Edelman, Bono, Peng, Rodriguez, Ho (2024) Copilot for Security RCT, SSRN 4648700 | 工作論文 | H1 對照設計參考 | 非已確認同儕審查；利益關係 | 書目一致；SSRN 拒絕存取（403）、作者說明頁已失效（404），**全文未讀** | 🟨 |
| R5 | Safi & Singh (2023) Phishing website detection SLR, JKSU-CIS 35(2):590–611 | 期刊 SLR | F2 方法依據 | 比較清單、視覺、規則、ML、DL | 書目一致；開放取用（CC BY-NC-ND），但 ScienceDirect 對自動化存取要求人機驗證，**未繞過、全文未讀** | 🟨 |
| R6 | Salloum, Gaber, Vadera, Shaalan (2022) IEEE Access 10:65703–65727 | 期刊 SLR | F2 方法依據 | 郵件語意特徵 | 全文：2006–2022 年 100 篇；並指出阿拉伯語釣魚郵件研究不足（支持「其他語言需另外驗證」） | ✅ |
| R7 | Pearce, Ahmad, Tan, Dolan-Gavitt, Karri (2022) IEEE S&P pp. 754–768 | 會議 | F5 動機 | 早期模型 | DOI 經 Crossref 確認；arXiv 全文：89 個情境、1,689 個程式、約 40% 有弱點 | ✅ |
| R8 | Debenedetti et al. — AgentDojo, NeurIPS 2024 D&B | 會議 | F3/F8 安全評估方法 | 97 任務、629 測試案例、同時量測正常任務 | 全文一致（utility 與 security 兩項指標） | ✅ |
| R9 | Mokry, Slife, Bishop, Quiroz, Guzzi, Chen, Crainiceanu, Needham (2021) IEEE BigData pp. 3324–3333 | 會議 | F9 核心相關研究 | 加法分享＋差分隱私的協同 IDS | 作者公開版全文：skPrototypes（加法分享的分散式**分群**）、dpkPrototypes（類別屬性差分隱私）、半誠實模型——與本專案的計數加總不同 | ✅ |
| R10 | Shamir (1979) CACM 22(11):612–613 | 期刊 | F9 理論 | 門檻式多項式分享 | 全文：(k, n) 門檻、k−1 次多項式插值 | ✅ |
| R11 | Bonawitz et al. (2017) ACM CCS pp. 1175–1191 | 會議 | F9 理論 | 原文為 ML | 全文：誠實但好奇與主動攻擊者兩種設定皆有證明、容忍任意使用者掉線——本專案皆未做到 | ✅ |
| R12 | NSA AISC (2026-05-20) CSI *MCP: Security Design Considerations*, U/OO/6030316-26 v1.0 | 官方指引 | F4 規則依據 | 非論文 | 日期、名稱、文件編號已查；NSA 網站對本機連線回 Access Denied，**完整 PDF 未讀** | 🟨 |
| R13 | OWASP MCP Security Cheat Sheet（取用 2026-11-29） | 社群指南 | F3/F4 規則依據 | 權限、信任邊界、執行控制 | 全文：最小權限、工具描述與 schema 完整性（含以雜湊鎖定已審查的工具定義）、沙箱隔離、敏感操作人工確認等 | ✅ |
| R14 | Jacobs, Romanosky, Edwards, Adjerid, Roytman (2021) EPSS, Digital Threats 2(3), DOI 10.1145/3436242 | 期刊 | F6 對照基準 | ROC AUC 0.838 | **正式版摘要（出版者存放於 Crossref）寫明 ROC AUC = 0.838，RF 正確**；正式版全文 ACM 拒絕存取、未讀；arXiv 2019 版全文用的是 PR AUC | ✅（數字依正式版摘要） |

## 未來研究方向的文獻（D 系列）

欺敵技術（honeytoken、honeyword、誘餌資料庫與文件）相關的 D1–D10 不屬於目前系統的依據，查證結果列在 [FUTURE_RESEARCH.md §5.7](FUTURE_RESEARCH.md)（2026-11-29：D1、D4、D7、D8、D9 已核對全文或預印本全文；D2、D5 只有書目；D3、D6、D10 為摘要層級）。

## 競品與既有平台（RF §4）

已完成第一輪比較，見 [COMPETITIVE_LANDSCAPE.md](COMPETITIVE_LANDSCAPE.md)：Wazuh、MISP、AI SOC／MDR、mcp-scan 等 MCP 掃描器、隱私保護 CTI／CIDS 研究。**結論：各功能均有既有對應物，不得宣稱創新性或「市場上沒有類似產品」。**
