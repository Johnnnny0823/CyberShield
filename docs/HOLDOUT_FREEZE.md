# 165 保留集凍結紀錄（HOLDOUT_FREEZE）

> 2026-11-29 凍結，隨 Research Prototype **v0.1.0-alpha** 發布。協定本身見 [EVALUATION_PROTOCOL](EVALUATION_PROTOCOL.md) §3。
> **本文件只記錄「要拿什麼版本、在什麼條件下評估」；保留集資料尚未公布，沒有執行、也沒有任何保留集結果。**

## 1. 為什麼要凍結

保留集的意義是「規則作者在寫規則時沒看過這些資料」。若等資料公布後才決定要評哪一版規則，就可能（即使無意）挑一個對新資料表現好的版本。所以在資料公布**之前**，先把要評估的版本、資料切分與判定規則寫死並 commit，之後照表執行。

## 2. 凍結的內容

| 項目 | 凍結值 | 怎麼驗證 |
|---|---|---|
| 程式版本 | Git tag **`v0.1.0-alpha`**（commit 見 PROGRESS 2026-11-29「v0.1.0-alpha 發布整理」） | `git -c safe.directory=D:/CyberSC rev-parse v0.1.0-alpha` |
| 規則雜湊 `rules_version` | **`70b2c99eeeb931ef`**（`message_url.py`、`message_rules.json`、`public_suffix.json`、`brands.json` 依序串接的 SHA-256 前 16 碼） | `holdout.py` 的 `rules_version()`；凍結值也寫在 `fixtures/datasets/external_registry.json` 的 `holdout_freeze` |
| 開發集截止 | 民國 **115 年 10 月**（`dev_until` = `11510`） | registry `datasets.tw165.dev_until` |
| 保留集起點 | 民國 **115 年 11 月**（`holdout_from` = `11511`），凍結時尚未公布 | registry `datasets.tw165.holdout_from`；`rows_holdout` = 0 |
| 開發集資料 | `tw165_2026-11-29.csv`，sha256 `8d7378bf6aae87206d1692f22110e03298dd357547474d3d8552e5b93736a069`，104,541 列 → 96,707 個正規化後網域 | registry `datasets.tw165.sha256` |
| 負樣本 | Tranco 前一萬 `tranco_2026-11-29.zip` sha256 `b2318720a646e6715beffde0b4c95d5e836de9f489c38fe36dfbf4e539789201`；政府網址 `govtw_2026-11-29.csv` sha256 `ded122e5bad64b323e692795faa43704ef2e39627ae249efcf6dc7386551cea8`（89 個） | registry `datasets.tranco`、`datasets.govtw` |
| 判定規則（事前固定） | 任一 high／critical，或至少 2 個 medium（同 H2）；另報「任一發現」。情資比對關閉（`INTEL-*` 不算） | `holdout.py` `flagged()` |
| 相依版本（凍結時量測） | Python 3.12.10；tldextract 5.4.0、idna 3.20、sqlalchemy 2.1.9、fastapi 0.165.0；uv 0.13.7；平台 Windows 11 10.0.26300 | 每輪結果檔的 `provenance` 會再記一次 |

### 凍結版本在開發集上的基準（可重複執行）

為了確認凍結的規則雜湊與已發布的數字一致，在乾淨工作區重跑一次開發集（開發集可重複評估）：

| 執行 | git | 工作區 | rules_version | 正樣本主要判定召回 | 任一發現 | Tranco 誤報 | 政府網址誤報 |
|---|---|---|---|---|---|---|---|
| `20261129T124312Z`（ADR-039 修正後，先前紀錄） | `0b137e9` | **有未提交修改** | `204c022e445cf0fd` | 0.10%（101／96,707） | 16.33% | 0.32%（32／10,000） | 1／89 |
| `20261129T154317Z`（本次，凍結版本） | `37507b9` | 乾淨 | `70b2c99eeeb931ef` | 0.10%（101／96,707） | 16.33%（15,790） | 0.32%（32／10,000） | 1／89 |

兩次的每個數字都相同；雜湊不同是因為先前那次在規則修改尚未 commit 時執行（`git_dirty: true`），commit 版本的位元組與當時工作區不完全一樣。**以本次（乾淨工作區）為凍結基準。**

## 3. 評估條件（資料公布後照做，不得更改）

1. 只在**民國 115 年 11 月（11511）以後的資料實際公布後**執行；`holdout.py fetch tw165` 重新下載，registry 會記錄新檔的雜湊與最新月份。
2. 從 tag 取出凍結版本，在**乾淨工作區**執行：

   ```powershell
   git -c safe.directory=D:/CyberSC checkout v0.1.0-alpha
   ```

   ```powershell
   cd backend/experiments; uv run --project .. python holdout.py eval --split holdout
   ```

3. `holdout.py` 會自動拒絕以下情況（不會用掉窗口）：
   - 規則雜湊不等於 `holdout_freeze.rules_version`；
   - `backend/app`、`fixtures/rules`、`fixtures/intel` 有未提交修改；
   - 尚無未使用的保留集月份（資料未公布）；
   - 要求列出漏判樣本（`--show-misses`）；
   - 資料檔雜湊與 registry 不符。
4. 第一次評估會用掉「11511 到當時最新月份」整個窗口（`holdout_spent_through`），之後不論規則是否修改都不能重評。
5. 與開發集完全相同的網域、相同註冊網域會被移除並計數；名稱主幹相同的另報（同一詐騙活動跨月洩漏指標）。
6. 結果只報彙總，存成新檔 `docs/results/external/<UTC>_tw165_holdout.json`，不覆寫；把結果**原樣**寫進 EVALUATION_PROTOCOL §4 與 RESULTS，包含不好看的數字。
7. 若在保留集評估前需要修改規則：**必須在資料公布前**另外 commit 一份新的凍結紀錄（更新本文件與 registry 的 `holdout_freeze`），並說明修改理由；資料公布後不得再改凍結版本。
8. 資料月份是否完整以警政署公布為準；若評估時最新月份明顯只公布一部分，等下一次公布再執行（在結果中註明使用的月份範圍）。

## 4. 自動化防護的證據

| 防護 | 測試（`backend/tests/unit/test_holdout_protocol.py`） |
|---|---|
| 資料未公布時拒絕 | `test_holdout_refuses_before_data_exists` |
| 窗口只能用一次，規則改了也不能重開；不列漏判 | `test_holdout_window_is_used_once_and_never_shows_misses` |
| 與開發集重複、同註冊網域被移除 | `test_dev_overlap_and_same_campaign_domains_are_removed_from_holdout` |
| **規則與凍結版本不同時拒絕，且不消耗窗口**（本次新增） | `test_holdout_refuses_rules_that_differ_from_the_freeze_and_does_not_spend_the_window` |
| 不覆寫、資料雜湊不符即中止 | `test_runs_are_never_overwritten_and_tampering_is_rejected` |

另在真實 registry 上實際執行一次 `holdout.py eval --split holdout`（2026-11-29）：輸出 `no unused holdout data (next window starts at 11511); fetch again after it is published`，結束碼 1，registry 未變更。

## 5. 限制

- 凍結只約束 T1（只看網域）任務；不代表 T2–T4 的能力。
- `rules_version` 只涵蓋四個規則檔；`ParsedURL`／`tldextract` 等相依版本變動也可能影響結果，因此每輪結果另記相依版本，比較時需一併檢查。
- 規則雜湊與凍結檢查都在作者自己的電腦執行，沒有第三方見證；可信度來自 Git 歷史（凍結紀錄的 commit 時間早於資料公布時間）。
