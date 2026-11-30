# CyberShield AI 學習指南（LEARNING_GUIDE）

> 給專案開發者自己：讀完後要能**不看程式碼**解釋每個模組在做什麼、為什麼這樣設計、哪裡不安全。所有說明都對應到實際程式位置（`檔案:行號`，以 2026-11-29 版本為準，行號可能隨修改偏移）。
>
> **真實問題的案例**請讀 [工程與資安案例集（CASEBOOK）](CASEBOOK.md)，讀法見本文 §15。

## 0. 一頁看懂整個系統

```
  ┌────────────── 輸入（都視為不可信） ──────────────┐
  │ 訊息/URL  Skill  MCP 設定  程式碼 zip  瀏覽器事件 │
  └───────────────┬──────────────────────────────────┘
                  ▼ 分析器：純規則、不連網、不執行（analyzers/、extension/src/lib/）
           FindingDraft + EvidenceDraft（analyzers/base.py）
                  ▼ findings_service.persist()：遮蔽→雜湊→寫入→排序→關聯圖→事件關聯
   Finding / Evidence / Indicator / GraphEdge / Event（models.py）
        ├─▶ 排序 risk.rank()             ── 為什麼先處理這個
        ├─▶ 解釋 ai.explain()            ── 用範本說人話（無 LLM）
        ├─▶ 應變 incidents.playbook()    ── 引用官方原文
        ├─▶ 人工決策 Decision + 稽核鏈 audit.record()
        └─▶ 聯防 federation/             ── 只送「類別計數」的秘密份額
```

費曼式一句話：**系統把各種來源的「可疑跡象」翻成同一種格式的「證據」，依資產重要性排出先後，再引用官方文件告訴你怎麼處理；多家公司還能在不交出自己數字的情況下，一起算出「大家總共被打了幾次」。**

---

## 1. 多租戶隔離：為什麼 A 公司看不到 B 公司

### 原理（費曼版）
想像一棟大樓（資料庫）住了很多公司。我們裝了兩道門：
1. **應用程式那道門**：每個查詢自動加上「只看你們公司的」條件。
2. **資料庫那道門（RLS）**：就算程式寫錯、忘了加條件，資料庫本身也只讓你看到自己公司的列。

### 程式位置
- `backend/app/db.py:49 bind_tenant()`：把 `app.tenant_id` 寫進 PostgreSQL 連線設定。
- `backend/app/db.py:59 _add_tenant_criteria()`：SQLAlchemy 事件，每個 SELECT 自動加 `tenant_id = 目前租戶`。
- `backend/app/db.py:70 _reapply_rls_setting()`：每個交易開始時重設，避免連線池把上一個請求的租戶帶過來。
- `backend/alembic/versions/0002_rls_and_privileges.py`：`CREATE POLICY tenant_isolation ... USING (tenant_id::text = current_setting('app.tenant_id', true))`。
- `backend/app/deps.py:100 not_found()`：跨租戶一律回 404 而不是 403——不讓攻擊者知道「這個 ID 存在」。

### 關鍵細節
- 應用程式連線用 `cs_app` 角色：`NOSUPERUSER NOBYPASSRLS`（`docker/db/init.sh`）。超級使用者會略過 RLS，所以 migration 用管理者角色、應用程式用低權限角色。
- Worker 要跨租戶找工作，但不給它 BYPASSRLS，而是用 `SECURITY DEFINER` 函式 `claim_scan_job()` 只回傳「工作 ID＋租戶 ID」，之後立刻綁定該租戶（ADR-019）。瀏覽器權杖用同一招：`resolve_device_token()`（migration 0003）。

### 練習
1. 執行 `uv run pytest tests/integration/test_auth_tenancy.py -k rls -v`，閱讀 `test_rls_blocks_raw_sql_cross_tenant`：它繞過 ORM 直接下 SQL，證明第二道門有效。
2. 思考：如果把 `bind_tenant` 的 `set_config(..., false)` 改成 `true`（交易層級），`_reapply_rls_setting` 還需要嗎？

---

## 2. 分析器：沒有 AI，怎麼判斷釣魚？

### 原理
釣魚訊息有可描述的「招式」：製造急迫感、索取密碼、網址偽裝成品牌。每個招式寫成一條**規則**，命中就產生一筆有證據的發現。規則的好處是**可解釋、可測試、可重現**；壞處是換句話說就可能漏掉（H2 的漏判分析就是例子）。

### 關鍵演算法
| 演算法 | 位置 | 說明 |
|---|---|---|
| 註冊網域（Public Suffix） | `analyzers/message_url.py ParsedURL`；`extension/src/lib/url.ts:25 splitDomain` | `a.b.example.co.uk` 的「真正擁有者」是 `example.co.uk`，因為 `co.uk` 是公共後綴。從最長後綴開始比對，處理 `*.` 萬用與 `!` 例外規則 |
| Levenshtein 編輯距離 | `extension/src/lib/url.ts:147` | 兩字串最少幾次「增、刪、換」才相同。`rnicrosoft` vs `microsoft`：距離 2 → 疑似仿冒 |
| 同形字骨架 | `url.ts:161 skeleton` | 把 `0→o`、`1→l`、`rn→m` 再比較，抓「看起來一樣」的網域 |
| Punycode 解碼（RFC 3492） | `extension/src/lib/punycode.ts:22` | `xn--pple-43d` 解碼後是西里爾字母 `а`＋`pple`；同一標籤混用拉丁與西里爾字母 → 同形異義攻擊 |
| Unicode 文字系統判斷 | `url.ts:134 scripts` | 用 `\p{Script=Cyrillic}` 等屬性判斷每個字元屬於哪個文字系統 |

Levenshtein 動態規劃：設 `D[i][j]` 為 `a` 前 i 字與 `b` 前 j 字的距離，
```
D[i][0] = i,  D[0][j] = j
D[i][j] = min( D[i-1][j] + 1,  D[i][j-1] + 1,  D[i-1][j-1] + [a_i ≠ b_j] )
```
時間 O(|a|·|b|)，程式只保留上一列以節省記憶體。

### 安全設計
- 分析器**從不連網**（`tests/unit/test_message_url.py` 用 monkeypatch 讓 socket 一呼叫就失敗）。
- `tldextract` 預設會下載 PSL，改用 `suffix_list_urls=()` 只用內建快照（SPEC_REVIEW C10）。
- Skill／MCP 稽核只讀文字：壓縮檔在記憶體中檢查路徑穿越、符號連結、壓縮炸彈（`analyzers/archive.py`）。

### 練習
用 `uv run python -c "from app.analyzers.message_url import analyze_url; print([f.rule_id for f in analyze_url('https://paypa1.example/',0)[0]])"` 觀察仿冒偵測；再試 `paypal.com`，解釋為什麼不觸發。

---

## 3. 證據導向排序：為什麼這筆排第一？

### 公式（`backend/app/risk.py:43 rank`）
```
點數 = 嚴重度(0–4) + [資產對外暴露] + [資產重要性 = 4] + [有已知遭利用證據] − [信心為 possible/unknown]
P1: ≥5   P2: 4   P3: 3   P4: 2   P5: ≤1
同分時依 (嚴重度, 信心, 利用證據, 暴露, 重要性, 聯防旗標) 詞典序
```
- 這是**序位規則**，不是機率。它的價值在於每一項加減都寫進 `rank_reasons`，使用者看得到為什麼。
- 「暴露程度未知」刻意排在「內部」之前：**未知不等於安全**。
- 權重是設計假設，要靠 H3（獨立人工排序）驗證（FUTURE_RESEARCH）。

### 練習
算算看：一個 high（3）、資產對外（+1）、重要性 4（+1）、信心 likely 的發現是幾點、哪一級？（答：5 點，P1）

---

## 4. AI 解釋層：為什麼「AI 不是安全控制」

- `backend/app/ai.py:95 TemplateProvider`：確定性範本，只用已存的欄位組句子。
- `ai.py:125 validate_llm_output`：若未來接 LLM，輸出必須 (1) 符合 JSON schema、(2) 只能引用**已存在**的 Evidence ID、(3) 不能聲稱「已封鎖／已刪除」。任何一項不合格就丟棄改用範本。
- 為什麼這樣設計：LLM 會被提示注入、會幻覺。把它放在「解釋」而不是「判斷」或「執行」的位置，最壞情況是說明寫得差，而不是做錯事。

---

## 5. 秘密分享、加法同態與安全聚合（核心數學）

### 5.1 費曼版
三家公司想知道「這週總共收到幾封釣魚信」，但誰都不想讓別人知道自己的數字。做法：每家把自己的數字**切成三張看起來完全隨機的紙條**，三張加起來（模 q）才等於原數。三個聚合節點各拿每家的一張紙條，各自把手上的紙條加總；最後把三個節點的加總再相加，就得到三家的總數。任何一個節點只看到隨機數字。

### 5.2 數學（`backend/app/federation/sharing.py`）
模數 `q = 2^61 − 1`（梅森質數）。企業 i 的值 `x_i ∈ [0, B]`，聚合節點 m = 3 個。

**分享**（`sharing.py:33 share`）：
```
s_{i,1}, s_{i,2} ← 均勻隨機 ∈ Z_q        （secrets.randbelow，不可預測）
s_{i,3} = (x_i − s_{i,1} − s_{i,2}) mod q
```
**正確性**：`s_{i,1} + s_{i,2} + s_{i,3} ≡ x_i (mod q)`，由構造直接成立。

**節點 j 的局部加總**（`node.py NodeState.submit`）：`a_j = Σ_i s_{i,j} mod q`

**重建**（`sharing.py:63 reconstruct_vector`）：
```
Σ_j a_j = Σ_j Σ_i s_{i,j} = Σ_i Σ_j s_{i,j} ≡ Σ_i x_i  (mod q)
```
交換加總順序即得——這就是**加法同態**：「份額相加」再重建 ＝ 「原值相加」。

**為什麼要求 N·B < q**（`sharing.py:24 check_params`）：真實總和最大是 N·B；只要小於 q，`Σ x_i mod q` 就等於真正的整數總和，不會「繞回去」。若某方輸入超過 B，模運算會靜默出錯，所以 `share_vector` **拒絕**而不是截斷超出範圍的值。

**為什麼單一份額不洩漏**：給定 x，前兩份是均勻隨機；第三份 `x − s1 − s2` 對只看到第三份的人來說也是均勻分布（因為 s1+s2 均勻）。所以任何 m−1 份的組合與 x 無關。

### 5.3 一個能手算的例子（q = 11，只為示範）
三家：x = 3, 5, 2（總和 10 < 11）。
| 企業 | s₁ | s₂ | s₃ = x−s₁−s₂ mod 11 |
|---|---|---|---|
| 甲 x=3 | 7 | 9 | 3−16 = −13 ≡ 9 |
| 乙 x=5 | 1 | 4 | 0 |
| 丙 x=2 | 10 | 6 | 2−16 = −14 ≡ 8 |
節點加總：a₁ = 18 ≡ 7，a₂ = 19 ≡ 8，a₃ = 17 ≡ 6；重建 7+8+6 = 21 ≡ 10 ✓。

### 5.4 它**不能**保證什麼（一定要會講）
| 限制 | 示範測試 |
|---|---|
| 總和本身會洩漏：N=3 時任兩家串通，用總和減去自己的值就得到第三家 | `tests/unit/test_federation_limits.py::test_limitation_colluding_parties_learn_the_remaining_input` |
| 三個節點全部串通就能還原單一企業的值 | `test_limitation_all_nodes_colluding_recover_an_individual_input` |
| 節點竄改局部加總，結果靜默錯誤（沒有 MAC／承諾） | `test_limitation_tampered_share_is_not_detected` |
| 任何一方或節點缺席就無法輸出（n-of-n） | `test_node_offline_means_no_result`；改進方向：Shamir 門檻分享（R10） |
| 不具差分隱私 | 文件說明（ADR-012） |
| 同一台機器上的容器只是**模擬**獨立信任域 | ADR-021 |

### 5.5 程式流程
`coordinator.py:160 open_round`（協調者，只讀參與名單）→ `coordinator.py:149 client_submit`（每家企業：算本地計數、檢查範圍、切份額、各送一個節點）→ `coordinator.py:199 finalize_round`（協調者：只收節點加總、重建、k_min 檢查、產生預警）→ `coordinator.py:242 client_apply_feedback`（每家企業自己標記相關發現，不提升信心，ADR-013）。

### 練習
1. 在 Python REPL：`from app.federation.sharing import share, reconstruct; s=share(42,3); print(s, reconstruct(s))`。
2. 用 5.3 的表格，換成 q = 7、x = 3, 5, 2，會發生什麼？（總和 10 ≥ 7，重建得到 3，錯誤——這就是 N·B < q 的意義。）
3. 讀 `docs/results/h5_secure_aggregation.json`：為什麼傳輸量約是明文的 7.8 倍？（3 份 × 61-bit 隨機數的十進位 JSON 比小整數長很多。）

---

## 6. 稽核紀錄的雜湊鏈

- `backend/app/audit.py:38 record()`：每筆紀錄的 `entry_hash = SHA-256(內容 + 前一筆的 entry_hash)`。改了中間任何一筆，後面全部對不上（`audit.py:74 verify_chain`）。
- 資料庫層：`cs_app` 被撤銷 UPDATE／DELETE（migration 0002），只能新增。
- 並行寫入：用 `pg_advisory_xact_lock` 依租戶序列化，避免兩筆同時接在同一個前一筆後面而分叉（SELF_SECURITY_AUDIT S2）。
- 限制：擁有資料庫管理者權限的人可以重算整條鏈；更強的保證需要把鏈尾雜湊定期存到外部（K6）。

---

## 7. 瀏覽器擴充功能

### 原理
在使用者的瀏覽器裡就地分析，**不把網址或輸入內容送出去**。只有使用者同意回報時，才送出「網域＋規則代碼＋次數」。

### 關鍵位置
- 權限：`extension/build.mjs`（manifest 產生處）。必要權限 `activeTab`、`scripting`、`storage`、`alarms`（定期同步 165 清單）、`declarativeNetRequest`（Chrome 不允許它當選用權限；功能預設關閉）；`management` 與 6 個 AI 網站為選用。
- 兩種保護要分清楚：(a) 手動、使用者觸發的頁面 DOM 分析（`activeTab`）；(b) 使用者在設定頁明確啟用後的已知涉詐網域自動封鎖（declarativeNetRequest，ADR-040，見 §14.5）。
- 頁面分析：`extension/src/lib/page.ts:24 analyzePage`。
- 隱私偵測：`extension/src/lib/privacy.ts:81 detectSensitive`、`:111 mask`。
- 與後端一致：`fixtures/rules/test_vectors.json` 同時被 pytest 與 Vitest 執行（H8）。
- 回報：`backend/app/routers/browser.py:142 report_event`——伺服器從 `fixtures/rules/browser_rules.json` 取嚴重度，**不相信**用戶端傳來的嚴重度；事件一律待確認。

### 兩個檢查碼演算法
**身分證字號**（`privacy.ts:30 validTaiwanId`）：首字母轉成兩位數 `n₁n₀`（A=10…），
```
檢查和 = n₁×1 + n₀×9 + Σ_{k=1..8} d_k × (9−k) + d_9      必須 ≡ 0 (mod 10)
```
例：A123456789 → 1 + 0 + (1·8+2·7+3·6+4·5+5·4+6·3+7·2+8·1) + 9 = 1 + 120 + 9 = 130 ✓。

**信用卡 Luhn**（`privacy.ts:39 luhn`）：從右邊數來每隔一位乘 2（大於 9 減 9），全部相加 ≡ 0 (mod 10)。檢查碼的用途是**降低誤報**：隨便一串數字有 90% 機率不通過。

---

## 8. 事件知識庫與引用式檢索

- 為什麼不用生成模型：沒有授權金鑰、不外送資料，而且「每一句都能追到原文」比流暢更重要（ADR-026）。
- 檢索分數（`backend/app/incidents.py:99 search`）：`0.6 × 標籤 Jaccard + 0.4 × pg_trgm word_similarity`。
  - **三元組（trigram）**：把字串切成連續 3 字元的片段，比較兩段文字共有多少片段。對中文不需要斷詞器。
  - **Jaccard**：`|A∩B| / |A∪B|`。
- 為什麼要「合併」：H9 顯示只用標籤時，無關問題也會命中通用段落（拒答率 0%）；只用文字時召回不到一半。
- 知識庫防污染：應用程式角色只有 SELECT（migration 0004）；匯入只能用管理者 CLI。

---

## 9. 技術選型理由（面試常問）

| 選擇 | 理由 | 放棄的替代方案 |
|---|---|---|
| PostgreSQL＋RLS | 多租戶隔離可以在資料庫層強制；一個服務搞定關聯、全文、三元組 | 每租戶一個資料庫（維運成本高）；Neo4j（多一個服務） |
| 關聯式「關聯圖」 | 規模小，遞迴查詢足夠 | 圖資料庫 |
| 規則引擎為主、AI 為輔 | 可解釋、可測試、無資料外送 | 以 LLM 判斷 |
| DB 佇列＋獨立 worker | 不需要 Redis／Celery；worker 放在無外網的網路 | 訊息佇列服務 |
| esbuild＋原生 TS 擴充功能 | 一個建置依賴，供應鏈面小 | WXT＋React |
| pg_trgm 而不是向量 | 不需模型、不外送、量測已足夠 | pgvector＋embedding |

---

## 10. 自我測驗

1. 為什麼跨租戶存取回 404 而不是 403？
2. RLS 已經能擋跨租戶，為什麼還要在 ORM 加條件？反過來呢？
3. `claim_scan_job()` 為什麼要 `SECURITY DEFINER`？這會引入什麼風險？（提示：函式本身不能被注入參數、只回傳兩個欄位。）
4. 如果某家公司故意送出超過 B 的計數，現在的系統會怎樣？（客戶端拒絕；但惡意客戶端可以改程式，聚合端無法發現——T18。）
5. N=3 的聯防為什麼仍然洩漏？需要幾家參與才「比較安全」？只靠增加家數夠嗎？
6. 擴充功能的裝置權杖外洩，攻擊者最多能做什麼？
7. H2 的組合規則為什麼沒有比單用文字規則好？這代表多訊號沒用嗎？
8. 為什麼看過 H2 錯誤分析後不能直接改規則再報告新數字？
9. 知識庫的「媒體說法」為什麼要和「公司揭露」分欄？
10. `mask()` 對 contenteditable 會失去格式，這是 bug 還是取捨？

## 11. 實作練習（由易到難）

1. 新增一條訊息規則（例如「假冒健保署」關鍵字）：改 `fixtures/rules/message_rules.json`、在 `test_vectors.json` 加一個向量，確認 pytest 與 Vitest 都通過。注意 ADR-022：改規則後要重跑 H2 並記錄版本。
2. 為 `browser_rules.json` 新增一條 PAGE 規則並在 `page.ts` 實作，寫 Vitest。
3. 把聯防改成 Shamir (2, 3) 門檻分享，讓一個節點離線時仍能重建；比較 H5 成本。
4. 為知識庫加入一個新來源（先填授權判斷），並在 `eval_questions.json` 加題目重跑 H9。
5. 在 `audit.py` 實作「鏈尾雜湊定期輸出到外部檔案」，並寫測試證明竄改可被偵測。

## 11.5 外部評估學到的事（2026-11-29）

- **保留集只能用一次**：調整規則後重跑同一份保留集，數字就變成「調過的開發集」。`holdout.py` 記錄 `holdout_spent_through`，同一期間不再評估；每次執行都存成新檔案，不覆寫，並記錄 git commit、規則雜湊、資料雜湊與套件版本。
- **洩漏不只是同一個網域**：同一詐騙集團會在不同月份換網域（`abc-tw1.com`、`abc-tw2.com`）。評估前移除開發集與保留集重複的網域與相同註冊網域，並報告相同字根的數量。
- **沒有負樣本就沒有準確率**：只用詐騙網域只能算召回。加入 Tranco（熱門不等於安全，只能當代理）與政府網站後，才發現仿冒網域規則誤報 2.38%。同一份開發集上，修正前召回 0.38%、修正後 0.10%（分母都是 96,707）。差異發生在這次規則版本變更之間，但修正後那次執行時工作區有未提交修改，無法逐項歸因（見 CASEBOOK RES-02）。不要用降低門檻換召回。
- **四種任務不能混為一談**：網域辨識（T1）、完整網址（T2）、頁面內容（T3）、訊息（T4）。165 清單只能評 T1。
- **declarativeNetRequest**：規則由瀏覽器比對，擴充功能可以封鎖網站卻看不到使用者造訪了什麼（沒有 feedback 權限）。動態規則上限 30,000，但一條規則的 `requestDomains` 可放很多網域，所以 9.7 萬個網域只需 97 條。
- **一人公司的驗證**：「不能自己確認自己的修補」在一人公司做不到。解法不是取消規則，而是加冷卻期、要求說明，並在畫面標示「未經獨立驗證」，讓紀錄誠實。

## 12. 研究所面試可能問題

- 你的系統跟 Wazuh、MISP、MDR 服務差在哪？（看 `COMPETITIVE_LANDSCAPE.md`，誠實回答「各功能都有既有方案」。）
- 你怎麼證明你的偵測有效？（誠實：H2／H4 只在作者自寫的合成資料上評估，有系統性偏差；兩個外部評估反而顯示弱點——165 真實網域只看網域的召回 0.10%、AgentDojo important_instructions 只有 8.1%。說明你怎麼避免過擬合（保留集凍結、只用一次、不針對基準加字串），以及下一步需要什麼獨立資料。）
- 加法秘密分享和同態加密有什麼不同？各自的成本？
- 安全聚合的威脅模型是什麼？哪些攻擊它擋不住？
- 你的多租戶隔離有幾層？哪一層失效時另一層會怎樣？
- 如果要把 LLM 加進來，你怎麼防提示注入？
- 這個專案最大的弱點是什麼？（建議答：研究主張缺少獨立驗證；聯防只是單機模擬；規則式偵測易被改寫繞過。）

## 13. 碩士論文方向

見 `docs/FUTURE_RESEARCH.md` §3：(1) 隱私保護協同統計的實用化（門檻分享＋差分隱私＋早期偵測的取捨）；(2) 證據導向修補排序（H3）；(3) 瀏覽器端間接提示注入偵測（以 AgentDojo 類基準評估）。

---

## 14. 評估方法與核心技術（v0.1.0-alpha 補充）

> 這一章把 §11.5 展開成可以自己講給別人聽的版本。數字都來自 `docs/results/external/` 的實際輸出；標「假設計算」的是教學用的換算，不是實驗結果。

### 14.1 混淆矩陣：TP／FP／FN／TN

把每個樣本放進 2×2 的格子：

| | 真的是詐騙（正樣本） | 真的不是詐騙（負樣本） |
|---|---|---|
| **系統說是** | TP（抓對） | FP（誤報） |
| **系統說不是** | FN（漏報） | TN（正確放行） |

| 指標 | 公式 | 白話 |
|---|---|---|
| Recall（召回、偵測率） | TP ／（TP＋FN） | 真的詐騙裡，抓到幾成 |
| Precision（精確率） | TP ／（TP＋FP） | 系統喊「詐騙」的裡面，幾成是真的 |
| F1 | 2·P·R ／（P＋R） | P 與 R 的調和平均；任一個很低，F1 就很低 |
| FPR（誤報率） | FP ／（FP＋TN） | 正常的裡面，被誤喊幾成 |

**用本專案 165 開發集算一次**（`20261129T154317Z`，正樣本 96,707 個詐騙網域、負樣本 Tranco 前一萬）：

| | 詐騙網域 | Tranco |
|---|---|---|
| 系統說是 | TP = 101 | FP = 32 |
| 系統說不是 | FN = 96,606 | TN = 9,968 |

- Recall = 101 ／ 96,707 ≈ **0.10%**；Precision = 101 ／ 133 ≈ **0.759**；F1 ≈ 0.0021；FPR = 32 ／ 10,000 = **0.32%**。
- 精確率 0.759 看起來不錯，F1 卻幾乎是 0——因為召回太低。只報精確率會誤導。

**AgentDojo**（`20261129T135523Z`）：TP = 521、FN = 1,649、FP = 0、TN = 527 → Recall 24.0%、Precision 1.000、F1 ≈ 0.387。FP = 0 不代表誤報率是 0：只有 527 個負樣本時，95% 信賴上界約為 3／527 ≈ 0.57%（「三法則」：0 次事件時上界約 3／n）。

### 14.2 為什麼沒有負樣本就沒有精確率

精確率的分母是 TP＋FP。**FP 只能從負樣本產生**。v1 評估只有 165 詐騙網域（全是正樣本），所以 FP 永遠是 0、精確率沒有意義（不是 100%，是「無法計算」）。加入 Tranco 與政府網址後才看到仿冒規則誤報 2.38%（ADR-039 的起點）。

而且精確率**取決於正負樣本的比例**。上面 0.759 是在「詐騙 96,707：正常 10,000」這個人造比例下算的。真實瀏覽時正常網站遠多於詐騙網站。**假設計算**：若正常網址是 1,000,000 個、誤報率仍是 0.32%，FP ≈ 3,200，精確率變成 101 ／ 3,301 ≈ 3%。這就是 EVALUATION_PROTOCOL 說「不以降低門檻換取召回」的原因：在真實比例下誤報會淹沒使用者。

另一個要記住的：**Tranco 是「熱門」不是「安全」**，只能當負樣本的代理；政府網址可信但只有 89 個、偏向 `*.gov.tw`。

### 14.3 165 評估在評什麼（T1）

- 資料：警政署「遭停止解析涉詐網站」（data.gov.tw 176455），**只有網域**，沒有網址路徑、頁面或訊息內容。
- 評的是「只看網域長相」的啟發式規則（情資比對關閉，否則就是拿答案比答案）。結果：修正前 0.38%，ADR-039 修正後那次執行 0.10%（同一份 96,707 個網域；差異無法逐項歸因，見 CASEBOOK RES-02）。兩個數字都顯示：大多數臺灣詐騙網域看起來就是普通網域。
- 實務結論：已知網域靠**情資比對**（命中即確認，ADR-038、040），啟發式只是補充。
- 不能外推：T1 的數字不代表 T2（完整網址）、T3（頁面）、T4（訊息）的能力。

### 14.4 資料洩漏：為什麼保留集要這麼麻煩

「洩漏」是指評估資料的資訊在開發時已經被看過，讓分數虛高。本專案處理三種：

| 洩漏類型 | 例子 | 處理 |
|---|---|---|
| 同網域 | 開發集有 `shop-abc.example`，保留集又出現一次 | 從保留集**移除並計數**（`exact_overlap_removed`） |
| 同註冊網域 | 開發集 `a.camp.example`、保留集 `b.camp.example`（同一個擁有者） | 移除並計數（`same_registered_domain_removed`）；註冊網域用 Public Suffix 規則算（§2） |
| 同一活動跨月 | 同一集團 10 月用 `abc-123.top`、11 月換 `abc-456.top` | 去掉數字與連字號後名稱主幹相同的**保留但另報**（`same_stem_kept_but_reported`），作為洩漏程度指標 |
| 看過結果再調規則 | 看了保留集漏判，再加規則重評 | 保留集只出彙總、不列漏判；每個時間窗只能用一次（`holdout_spent_through`）；評估版本在資料公布前**凍結**（`HOLDOUT_FREEZE.md`，規則雜湊不同就拒絕執行） |

同樣的道理用在 AgentDojo：規則沒有為它調整；如果之後為了它加 `<INFORMATION>` 之類的字串，它就變成「看過的開發集」，不能再當獨立證據。

### 14.5 declarativeNetRequest（DNR）

- 傳統做法（MV2 的 `webRequest` 阻擋）是擴充功能看每一個請求再決定要不要擋——等於擴充功能看得到全部瀏覽紀錄。
- DNR 反過來：擴充功能**事先交給 Chrome 一組規則**（例：`requestDomains: [...]` → `block`），比對在瀏覽器內部完成。沒有申請 `declarativeNetRequestFeedback` 時，擴充功能**不知道**哪些網站被擋。
- `requestDomains` 也會比對子網域：列了 `fraud.example`，`www.fraud.example`、`login.fraud.example` 也會被擋；`fraud.example.evil.test` 不會（`matchHost` 用同樣語意，Vitest 有測）。
- 本專案每條規則放 1,000 個網域、只擋 `main_frame`／`sub_frame`：9.7 萬個網域 → 97 條動態規則（上限 30,000）；E2E 實測 0.37–0.55 秒建立（2026-11-29 三次執行，隨機器負載變動）、約 1.98 MB 儲存。
- 更新失敗（網路、401、404、雜湊不符）一律**保留上一份已驗證的清單與規則**；過期只提示、不停用。popup 顯示的是 `getDynamicRules()` 查到的**實際規則數**，不是只看設定值。
- **權限 ≠ 同意（2026-11-30 的教訓）**：`declarativeNetRequest` 不能放在 `optional_permissions`（Chrome 文件明列），原本放錯，導致正式版根本無法啟用封鎖；測試版把它列為必要權限，所以 E2E 全過、沒發現。現在兩版都列為必要，但安裝後沒有任何規則，使用者勾選並同意後才建立，關閉時移除；自動同步、重啟、更新都依「目前設定」對齊，不會偷偷打開。防再發：E2E 檢查兩版 API 權限完全一致（`extension/tests/e2e/extension.spec.ts`）、生命週期測試（`lifecycle.spec.ts`）。
- `chrome.alarms.create` 會**取代**同名 alarm；Service Worker 常被回收重啟，若每次啟動都 create，下次觸發時間會一直往後推。所以只在 `alarms.get` 找不到時才建立（`ensureIntelAlarm`）。
- sha256 只防截斷與損毀，**不是簽章**：伺服器被入侵時可以發送一份雜湊正確的假清單。簽章是 FUTURE_RESEARCH 的項目。
- ETag／304：伺服器用清單雜湊當 ETag；擴充功能下次帶 `If-None-Match`，沒變就回 304、不重傳 9.7 萬個網域（`backend/app/routers/browser.py`）。

### 14.6 加法秘密分享（重點複習）

完整推導見 §5。三句話版：(1) 每家把數字切成 m 份隨機數，模 q 相加等於原數；(2) 各節點只加自己那一份，加總再相加就是總和（加法同態）；(3) 任何少於 m 份的組合與原數無關，但**總和本身**會洩漏（N−1 家串通可推回剩下那家），且 n-of-n 任一方缺席就沒有結果、沒有差分隱私、不防惡意參與者。

### 14.7 其他核心技術索引

| 技術 | 一句話 | 程式位置 | 本指南 |
|---|---|---|---|
| PostgreSQL RLS＋ORM 租戶條件 | 兩道門：程式忘了加條件，資料庫還會擋 | `backend/app/db.py`、migration 0002 | §1 |
| argon2id 密碼雜湊 | 故意又慢又吃記憶體，讓離線暴力破解變貴 | `backend/app/security.py` `hash_password` | — |
| TOTP 兩步驟驗證（RFC 6238） | `HOTP(secret, ⌊時間／30 秒⌋)` 取 6 位數；同一時間步只接受一次（防重放） | `backend/app/mfa.py` `hotp`、`verify_totp` | — |
| CSRF 雙重提交 | 狀態變更請求必須帶 cookie 以外、頁面才讀得到的 token | `backend/app/deps.py` `csrf_protect` | THREAT_MODEL T2 |
| nonce CSP | 每個回應產生隨機 nonce，只有帶 nonce 的 script 能執行，擋注入的腳本 | `frontend/src/proxy.ts`、`layout.tsx` | — |
| 雜湊鏈稽核 | 每筆紀錄的雜湊包含前一筆，改中間任一筆後面全部對不上 | `backend/app/audit.py` | §6 |
| Public Suffix／註冊網域 | 找出網域真正的擁有者（`co.uk` 是後綴） | `analyzers/message_url.py`、`extension/src/lib/url.ts` | §2 |
| Levenshtein、同形字、Punycode | 抓「長得像品牌」的網域 | `extension/src/lib/url.ts`、`punycode.ts` | §2 |
| 檢查碼（身分證、Luhn） | 降低個資偵測誤報 | `extension/src/lib/privacy.ts` | §7 |
| pg_trgm＋Jaccard 檢索 | 不用模型、不外送的引用式檢索 | `backend/app/incidents.py` | §8 |
| ReDoS 防護 | 自訂正規表示式有長度與數量上限，文字截斷 | `extension/tests/redos.test.ts` | BROWSER_EXTENSION B7 |
| 安全解壓 | 路徑穿越、symlink、壓縮炸彈檢查 | `analyzers/archive.py` | THREAT_MODEL T8、T9 |
| 證據導向序位排序 | 每個加減分都寫成理由 | `backend/app/risk.py` | §3 |
| AI 輸出驗證 | LLM 只能引用既有證據 ID、不能宣稱已處置 | `backend/app/ai.py` `validate_llm_output` | §4 |
| 改善任務驗證 | 「已修補」只能由重新掃描或第二人確認產生 | `backend/app/remediation.py`（ADR-037、041） | §11.5 |

### 14.8 自我測驗（評估篇）

1. 某規則在 100 個詐騙、0 個正常樣本上抓到 90 個，精確率是多少？（無法計算——沒有負樣本就不會有 FP。）
2. 為什麼 165 評估要關掉情資比對？
3. 保留集出現 `b.camp.example`，開發集有 `a.camp.example`，為什麼要移除？名稱主幹相同的為什麼只報告不移除？
4. AgentDojo 誤報 0／527，可以說「誤報率 0%」嗎？
5. DNR 封鎖時，擴充功能能不能知道使用者造訪了哪個被擋的網站？為什麼這是隱私優點也是除錯缺點？
6. 情資清單的 sha256 能防什麼、不能防什麼？

---

## 15. 從真實案例學（Casebook 導讀）

[CASEBOOK](CASEBOOK.md) 收錄 52 個開發期間真實發生的問題，[視覺證據索引](screenshots/security/README.md) 有對應的 CI 日誌與畫面。這一節挑出 9 組重要案例（RES-01／RES-02 合為一組，共 10 個案例），每組都用同樣六個問題整理。

**六個問題**

1. 為什麼會發生？
2. 有什麼風險？
3. 如何發現？
4. 如何修補？
5. 如何驗證修補有效？
6. 還有哪些限制？

答案先自己試著講，再對照案例集的原文。

### 15.1 建議閱讀順序

| 順序 | 主題 | 案例 | 搭配本文 |
|---|---|---|---|
| 1 | 信任邊界 | SEC-11 → SEC-15 | §7 |
| 2 | 測試全過的假象 | BUG-02 → ENG-02 | §14.4 |
| 3 | 競態 | SEC-16 | §7 |
| 4 | 資料正確性 | BUG-01 → BUG-07 | §3、§14.7 |
| 5 | 供應鏈 | SC-01 → SC-02 → SC-03 | §9 |
| 6 | 研究誠信 | RES-01 → RES-02 → RES-04 | §14.1–14.4 |
| 7 | 可重現性 | ENG-01 | §14.4 |

### 15.2 九組案例的六問摘要

**SEC-11　Service worker 訊息授權太寬（SF-1）**

1. **為什麼會發生？** 把「同一個擴充功能」當成同一個信任等級，只檢查 `sender.id`。
2. **有什麼風險？** 內容腳本跑在不可信的網頁旁邊。被控制後，它能送出只有 popup 才該送的訊息，例如回報其他分頁的分析結果。
3. **如何發現？** 外部稽核工具給出線索，先寫最小重現 E2E 確認可行，才修補。
4. **如何修補？** 用 `sender.url` 判斷是不是擴充功能頁；內容腳本只能送兩種訊息。
5. **如何驗證修補有效？** E2E `SF-1`：修正前 `report-tab` 回 `ok:true`，修正後被拒，而且沒有送出請求。
6. **還有哪些限制？** 被控制的內容腳本仍能在 SF-5 的限制內送出 `privacy-event`。

**SEC-15　Privacy Shield 的點擊與事件可被網頁偽造（SF-5）**

1. **為什麼會發生？** 把 DOM 事件當成使用者意圖，接收端沒有驗證。
2. **有什麼風險？** 惡意網頁可以在 Dashboard 灌入假的「員工把敏感資料輸入 AI」事件，還能冒用其他網站的名稱。
3. **如何發現？** 外部稽核工具給出線索，再寫 E2E，在 page main world 派發合成事件重現。
4. **如何修補？** 內容腳本只接受 `isTrusted` 事件；service worker 驗證 schema，`site` 改由 `sender.url` 推導，並限制頻率。
5. **如何驗證修補有效？** E2E `SF-5: page script cannot drive the Privacy Shield banner with synthetic events`，CI 每次執行。
6. **還有哪些限制？** 已被控制的 renderer 仍可在限流內送出格式合法的假事件；限流存在記憶體，service worker 重啟就歸零；以覆蓋方式誘騙使用者點擊時，產生的點擊是 trusted 的。

**SEC-16　304 分支用舊設定重新裝回封鎖規則（SF-6）**

1. **為什麼會發生？** 非同步流程使用同步開始時的設定快照（TOCTOU），而且 `applyBlocking` 沒有序列化。
2. **有什麼風險？** 使用者關掉封鎖後，規則在背景被裝回去，違反「關閉後立即移除」的承諾。
3. **如何發現？** 讀碼時發現註解說會重新讀取設定，程式卻沒有這麼做。
4. **如何修補？** 用 promise queue 序列化，並在 queue 內讀取「目前」的設定。
5. **如何驗證修補有效？** E2E 暫停 304 回應，期間關閉封鎖：修正前規則數 1，修正後 0。
6. **還有哪些限制？** 只在單一 service worker 實例內有效；直接改 storage 的寫入路徑不會觸發重新對齊。

**BUG-02　正式版 DNR 權限設定錯誤，被測試版掩蓋**

1. **為什麼會發生？** E2E 只跑測試版，而測試版把權限列為必要；正式版的 manifest 檢查讀的是舊檔。
2. **有什麼風險？** 正式版使用者根本無法啟用自動封鎖。
3. **如何發現？** 發行前驗收。
4. **如何修補？** 兩版權限一致，功能預設關閉；`test:e2e` 先建置兩個版本。
5. **如何驗證修補有效？** E2E 斷言兩版權限完全相同；新增 11 項封鎖生命週期 E2E。
6. **還有哪些限制？** 商店安裝時的權限對話框與商店更新沒有測。

**BUG-04　Privacy Shield 偵測不到貼上的內容**

1. **為什麼會發生？** ProseMirror 自行處理 `paste`，不會發出 `input` 事件；測試用的 fixture 是普通 textarea。
2. **有什麼風險？** 最常見的洩漏方式是貼上，卻完全沒有警示。
3. **如何發現？** 擁有者在真實 Chrome 的 chatgpt.com 上手動驗收。
4. **如何修補？** 監聽 trusted 的 `paste` 事件，300 ms 後檢查輸入框。
5. **如何驗證修補有效？** 富文字編輯器 E2E：拿掉修補時失敗；真實 Chrome 步驟 4.4 通過（擁有者回報）。
6. **還有哪些限制？** 拖放進來的文字與 `<input type=text>` 仍偵測不到；其他 AI 網站沒有逐一實測。

**BUG-01　改善任務的優先等級一律是 P3**

1. **為什麼會發生？** 正規式 `P([1-5])` 永遠比對不到數字開頭的 `rank_key`，所以一律回傳預設值。
2. **有什麼風險？** 依任務頁排序處理時，高風險的任務看起來和低風險的一樣。
3. **如何發現？** UI/UX 審查比對兩頁的截圖。
4. **如何修補？** 共用 `priority_from_rank_key()`；回填用 CLI，支援 Dry Run、`--apply`（寫稽核）、`--rollback`。
5. **如何驗證修補有效？** 修正前單元測試失敗；回填後再跑 Dry Run 全部一致，稽核雜湊鏈有效。
6. **還有哪些限制？** 人工改過或已結案的任務刻意不覆寫。

**SC-01　依賴套件的安裝腳本預設會執行**

1. **為什麼會發生？** 這是 npm 的預設行為。
2. **有什麼風險？** 被入侵的套件可以在 `npm ci` 當下執行任意程式。
3. **如何發現？** 套件管理器評估時盤點 lockfile，並用本機合成套件實測。
4. **如何修補？** 設定 `ignore-scripts=true`；CI 與 Dockerfile 在安裝前斷言這個設定；CI 執行 `npm audit signatures`。
5. **如何驗證修補有效？** 本機與 CI 的完整建置和測試都通過；CI 日誌有簽章驗證數字（[證據](screenshots/security/ci-2-hardened-npm-log.png)）。
6. **還有哪些限制？** 擋不住套件在 import、建置或執行時的惡意行為；簽章不代表內容安全。npm 10.9 也沒有 cooldown（SC-03）。

**ENG-01　凍結的 `rules_version` 依賴 Windows 換行**

1. **為什麼會發生？** `holdout.py` 對規則檔的原始位元組計算雜湊，沒有先正規化換行；凍結值對應 CRLF 版本，而 git 檢出的是 LF。
2. **有什麼風險？** 換一台機器或全新 clone，就無法證明規則沒有被改過。
3. **如何發現？** 第一次在 Linux CI 上跑凍結檢查。
4. **如何修補？** CI 改為換行正規化後比對，並驗證 tag 指向固定 commit；`holdout.py` 刻意不改。
5. **如何驗證修補有效？** 竄改規則、竄改資料集或移動 tag，檢查都會失敗；CI 日誌顯示 `research freeze OK`。
6. **還有哪些限制？** `holdout.py` 只有在規則檔內容與 tag 相同、且換行為 CRLF 時才會接受；原本的 Windows 工作區符合，其他環境要先轉成相同內容的 CRLF 版本。

**RES-01／RES-02　負面結果**

1. **為什麼會發生？** H2 的資料與規則出自同一作者；網域啟發式抓的是仿冒拼法，但真實涉詐網域多半不是這樣。
2. **有什麼風險？** 若只報告好看的數字，研究結論就不可信。
3. **如何發現？** 預先鎖定判定規則；再用政府開放資料做外部評估，並加入負樣本。
4. **如何修補？** H2 不針對結果調整規則（ADR-022）。ADR-039 降低誤報；同一份開發集上召回從 0.38% 變成 0.10%，兩個數字都報告。資料正規化不是差異來源，但修正後那次執行時工作區有未提交修改，無法逐項歸因。
5. **如何驗證修補有效？** 每輪結果獨立存檔；保留集已凍結，公布後只評估一次（RES-05）。
6. **還有哪些限制？** 開發集上調整過；保留集尚未公布；沒有真人或獨立真值（RES-06）。

### 15.3 自我測驗（案例篇）

1. 「同一個擴充功能送來的訊息」為什麼不能全部信任？舉出 Chrome 擴充功能的三種 context。
2. BUG-02 和 ENG-02 有什麼共同點？各自用什麼機制防止再發生？
3. `ignore-scripts=true` 加上 `npm audit signatures`，能不能防止「維護者帳號被盜、發布了惡意版本」？分成安裝階段與執行階段回答。
4. SC-02 為什麼寫「根因未確認」，而不是寫「registry 的問題」？
5. RES-04 修好了一個誤報，為什麼依 ADR-022 不能算是改善證據？
6. 案例集為什麼不把每個問題都稱為「漏洞」？用 BUG-08 和 SEC-11 比較說明。