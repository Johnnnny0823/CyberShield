# Incident Intelligence（事件知識庫與引用式應變建議）

> 2026-11-29｜Phase 2 M3。決策：ADR-026（引用式、不依賴生成模型）、ADR-027（先用 pg_trgm，不先上向量）、ADR-030（來源授權）。原規格中的 DATA_SOURCE_REGISTRY、DATA_GOVERNANCE、RAG_ARCHITECTURE 依 PHASE2_REVIEW X10 合併於此；RAG 評估結果在 `RESULTS.md` H9。

## 1. 它做什麼、不做什麼

- **做**：針對一個發現事項（或使用者的問題），從已查證來源中找出「事前預防／事中偵測與應變／事後復原」三階段的相關段落，**逐字**列出並附來源、條號或章節、版本、取得日期、授權判斷與適用條件；並列出標籤相符的臺灣公開事件（只列來源揭露的事實）。
- **不做**：不用生成模型改寫或補充；不推論歷史事件的原因；找不到相關來源時不硬湊——該階段明確顯示「無法確認」。

## 2. 資料來源登錄（Data Source Registry）

| 來源 | 收錄內容 | 授權判斷 | 狀態 |
|---|---|---|---|
| 數位發展部《資通安全事件通報應變及演練辦法》（全國法規資料庫，修正日期 民國115年01月05日） | 第2、6、8、11條逐字條文（通報 1 小時、損害控制或復原 72／36 小時、1 個月內提交調查處理改善報告） | 法規命令依著作權法第 9 條不受保護 | ✅ 收錄 5 段 |
| NIST SP 800-61 Rev. 3（2025-04） | 6 句建議原文（政策、協調機制、圍堵準則、復原作業、備份完整性檢查、經驗分享） | **已核對** NIST「Copyrights & Disclaimers」：網站資訊為公開資訊，可散布或複製（標示有著作權者除外），請求標示來源 | ✅ 6 段，已在 PDF 全文逐字比對 |
| CISA #StopRansomware Guide（Publication: October 2023） | 10 條預防與應變清單原文（部分為節錄，已標示） | **已核對** PDF 標示 TLP:CLEAR：揭露不受限制，在一般著作權規則下可不受限制散布 | ✅ 10 段，已在 PDF 全文逐字比對 |
| iThome「上市櫃公司資安事件公告」 | 6 件臺灣上市櫃公司資安事件：日期、公司、攻擊類型、公司重訊內容摘要、媒體說法（分開欄位）、連結 | 新聞受著作權保護 → **只存事實與連結** | ✅ 收錄 6 案；**6 篇全文已以瀏覽器閱讀**並補上公司自述的影響與應變作為（網站拒絕自動化抓取，未繞過） |
| ipas-quiz「臺灣資安事件時間軸」 | — | 未標示授權、使用條款或 API；內容彙整自新聞 | ❌ 不擷取，只作人工發現索引（PHASE2_REVIEW X9） |
| 公開資訊觀測站、資安署月報、TWCERT/CC、TACERT、金管會、MITRE ATT&CK、KEV、EPSS、OSV | — | 各有不同取得方式與條款 | ⬜ 未收錄（見 §6） |

資料檔：`fixtures/kb/sources.json`、`passages.json`、`cases.json`；評估題目 `eval_questions.json`。

## 3. 資料模型

- `kb_sources`：來源鍵、名稱、發布者、網址、版本、取得日期、授權狀態與說明。
- `kb_passages`：逐字段落、條號／章節、階段（prevention / detection_response / recovery）、標籤、適用條件、是否節錄。
- `kb_cases`：事件日期、標題、組織、產業（未揭露為空）、攻擊類型、**公司揭露內容**、根本原因（只有公司自述才填）、影響、**媒體或第三方說法**（與公司說法分欄）、證據等級、查證狀態、連結。

規格要求的 CVE／CWE／ATT&CK 欄位已保留於資料檔（`cve`、`attack_techniques`），目前收錄的案例來源都**沒有揭露**這些資訊，因此為空，不推測。

## 4. 檢索方法（ADR-027）

```
score = 0.6 × 標籤相似度（Jaccard，只計具體標籤；只有通用標籤時給 0.3）
      + 0.4 × pg_trgm word_similarity(問題, 段落)
排除：標籤分數為 0 且文字相似度 < 0.3 的段落；分數 < 0.25 不視為支持證據（評估前固定）
每階段取前 3 段
```

- 發現事項的標籤由規則代碼決定（`incidents.tags_for_finding`：釣魚類→phishing＋credential_exposure、秘密外洩→credential_exposure、依賴／套件→supply_chain…）。
- 為什麼不用向量：本地 embedding 模型依賴龐大、外部 API 違反資料不外送；在 21 段的小知識庫上，標籤＋三元組已達 H9 的召回（見 RESULTS）。若知識庫擴大到數百段以上且召回下降，再依 ADR-027 評估 pgvector。

## 5. 安全設計（知識庫污染與不可信內容）

| 風險 | 控制 | 驗證 |
|---|---|---|
| 租戶或被入侵的應用程式改寫知識庫 | 知識庫表格對 `cs_app` 只有 SELECT；匯入只能用管理者角色的 CLI `python -m app.cli kb-import` | `test_app_role_cannot_modify_knowledge_base` |
| 段落內含指令（間接提示注入） | 沒有任何模型讀取知識庫；段落只當純文字顯示（React 輸出編碼） | 讀碼；`test_query_is_treated_as_data` |
| 來源被改寫後失真 | 每段記錄來源版本與取得日期；以檔案雜湊追蹤（Git） | 讀碼 |
| 把媒體說法當成事實 | 案例中公司揭露與媒體說法分欄；UI 標示「未經公司確認」 | `test_supply_chain_cases_are_facts_only` |
| 新聞著作權 | link-only 來源不得提供段落 | `test_every_passage_and_case_has_a_registered_licensed_source` |

## 6. 限制與後續

- 知識庫很小（21 段、6 案），只涵蓋通報時限、勒索軟體與一般事件應變；許多發現事項（例如 MCP 設定問題）只會得到通用建議或「無法確認」。
- 臺灣案例以報導全文為準；未直接查閱公開資訊觀測站重大訊息原文（屬於二手來源中轉述的公司說法）。
- 「建議是否適用」需要專家評估，目前沒有量測（FUTURE_RESEARCH）。
- 後續來源優先順序：資安署公開月報（需確認授權）、CISA KEV（結構化、公開）、MITRE ATT&CK（需遵守其使用條款與標示）。
