# 文獻查證紀錄（LITERATURE_VERIFICATION）

> 2026-11-28｜方法：網路書目檢索（搜尋引擎結果、出版者與機構典藏頁面摘要）。**只核對書目資訊與摘要層級內容，未取得或閱讀全文**；因此本次沒有任何條目升為「✅ 已核對書目＋全文要點」。
> 本檔是 `LITERATURE.md` 的查證附錄；狀態欄更新建議見下表最右欄，整合進 `LITERATURE.md` 前以本檔為準。

| 編號 | 查證結果 | 與 RF 描述的差異／疑點 | 建議狀態 |
|---|---|---|---|
| R1 | 找到論文：*Unaware, Unfunded, Untrained and Unsupported: A Systematic Review of SME Cybersecurity*，作者 Carlos Rombaldo Junior、Ingolf Becker、Shane Johnson；arXiv 2309.17186（v2 標頭為 Journal of Cybersecurity）。早期版本題名為 *Unaware, Unfunded and Uneducated*。 | ① 題名與 RF 寫法只差標點（RF 在 "and" 前多一個逗號）。② **納入研究數不一致**：RF 寫 53 篇；一份二手摘要寫「2017–2024 年 132 篇同儕審查研究」——可能是不同版本，**需讀全文確認**。③ 未找到 OUP 正式出版頁的確認（RF 的 tyag030 連結未驗證）。 | 🟨 |
| R4 | SSRN 4648700：Benjamin G. Edelman、James Bono、Sida Peng、Roberto Rodriguez、Sandra Ho（皆為 Microsoft）；2023-12-02 上架、2024-04-08 修訂；另有 2024 年 1 月同名白皮書。 | 仍是工作論文，未找到同儕審查期刊版本；作者為受評產品廠商員工（利益關係，與 RF 描述一致）。 | 🟨 |
| R5 | Asadullah Safi、Satwinder Singh，*A systematic literature review on phishing website detection techniques*，JKSU-CIS 35(2):590–611，2023，DOI 10.1016/j.jksuci.2023.01.004；分析 80 篇論文。 | 與 RF 一致（RF 未列作者，現已補）。 | 🟨 |
| R6 | Said Salloum、Tarek Gaber、Sunil Vadera、Khaled Shaalan，IEEE Access 10:65703–65727，2022，DOI 10.1109/ACCESS.2022.3183083；回顧 2006–2022 年 100 篇文章。 | 與 RF 一致。另有一個典藏站把作者列為他人，判斷為該站的中繼資料錯誤。 | 🟨 |
| R8 | Edoardo Debenedetti、Jie Zhang、Mislav Balunović、Luca Beurer-Kellner、Marc Fischer、Florian Tramèr（ETH Zurich、Invariant Labs），NeurIPS 2024 Datasets & Benchmarks；arXiv 2406.13352。97 個任務、629 個安全測試案例。 | 數字與 RF 一致。 | 🟨 |
| R9 | Laylon Mokry、Paul Slife、Patrick Bishop 等，IEEE BigData 2021，pp. 3324–3333（DBLP），IEEE Xplore 9671428；提出 skPrototypes（加法秘密分享的分散式分群）與 dpkPrototypes（類別屬性差分隱私）。 | 書目與 RF 一致。**方法是分群式 CIDS，本專案只做計數加總**——兩者不同，不可宣稱等同（RF 已有此提醒）。 | 🟨 |
| R12 | NSA AI Security Center，Cybersecurity Information Sheet *Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation*，2026-05-20 發布，文件編號 U/OO/6030316-26，v1.0（NSA 官網新聞稿與 PDF）。 | 與 RF 一致。僅讀到摘錄，未讀完整 PDF。 | 🟨 |
| R14 | arXiv 1908.04856：Jay Jacobs、Sasha Romanosky、Ben Edwards、Michael Roytman、Idris Adjerid。 | ① **未能確認** Digital Threats 2021（DOI 10.1145/3436242）正式版的作者與卷期。② **未能確認 AUC 0.838**——此數字在找到正式版全文前不得引用。③ EPSS 已有第三版模型（arXiv 2302.14172），RF 引用的是最早版本。 | 🟨（數字未核對） |

## 本次未查證

R2、R3、R7、R10、R11、R13（RF 已提供完整書目或為官方文件，風險較低，仍待核對）；競賽作品（未取得原文，維持 ❌）；RF §4 的競品比較（尚未檢索）。

## 對系統文件的影響

- 不需要修改任何功能或研究結論：本專案未引用 R1 的 53 篇、R14 的 AUC 0.838 作為系統依據。
- 企劃書引用 R1、R14 的具體數字前，必須先取得全文核對。

## 來源

- [arXiv 2309.17186（R1）](https://arxiv.org/html/2309.17186v2)
- [SSRN 4648700（R4）](https://papers.ssrn.com/abstract=4648700)、[Edelman 說明頁](https://www.benedelman.org/randomized-controlled-trial-for-microsoft-security-copilot/)
- [Peeref（R5）](https://peeref.com/works/26944449)、[UiTM 典藏（R5）](https://openaccess.library.uitm.edu.my/find/Record/doaj-art-4594b3ccef6540a69e82ea6dc2210a75)
- [Salford 典藏（R6）](https://salford-repository.worktribe.com/output/1562809/a-systematic-literature-review-on-phishing-email-detection-using-natural-language-processing-techniques)
- [arXiv 2406.13352（R8）](https://arxiv.org/abs/2406.13352v3)、[NeurIPS 2024 proceedings（R8）](https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract.html)
- [DBLP（R9）](https://dblp.dagstuhl.de/rec/conf/bigdataconf/MokrySBQGCCN21.html)、[UMBC/MDSOAR（R9）](https://mdsoar.org/items/e61a83ca-babf-4159-8f22-a64177c257c0)、[IEEE Xplore（R9）](https://ieeexplore.ieee.org/document/9671428)
- [NSA 新聞稿（R12）](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4496698/)、[NSA PDF（R12）](https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf)
- [arXiv 1908.04856（R14）](https://arxiv.org/pdf/1908.04856)、[arXiv 2302.14172（EPSS v3）](https://arxiv.org/abs/2302.14172)
