# Engineering & Security Casebook
# 工程與資安問題案例集

> **用途**：集中整理 CyberShield 開發期間真實發生的問題。每個案例都記錄問題怎麼被發現、根因、修補或決策理由、回歸測試、證據與剩餘風險。
> **不是什麼**：
> - 這不是新的 issue tracker；
> - 也不取代原始報告。每個案例只摘要，細節以「原始報告」連結為準。
> - 數字與狀態都抄自原始紀錄，不重新解讀。
>
> **整理日期**：2026-11-30，依據 `main@19b13a6` 的文件與 git 歷史。

## 怎麼讀

- **分類**：
  - **SEC**：系統本身的資安發現。
  - **SC**：軟體供應鏈。
  - **BUG**：功能缺陷。
  - **ENG**：工程、建置與相容性。
  - **UX**：可用性與無障礙。
  - **RES**：研究與評估限制。
- 並非每個問題都是資安漏洞。資料錯誤、測試缺口、研究限制分開歸類。
- **「原始 ID」** 保留原文件的編號，例如 SF-3、S1、K9、P1-1、ADR-039。沒有原始編號時寫「—」，並指出出處段落。
- **日期與版本**：只寫有證據的部分。「修正於」指包含修正的第一個 tag；沒有 tag 的寫 `main@<commit>`（Unreleased）。
- **根因**：原始紀錄沒有核對程式時，標成「未確認」或「推測」，不寫成已確認。

### 狀態定義

| 狀態 | 意思 |
|---|---|
| Fixed & Verified | 已修正，且有修正前失敗、修正後通過的測試或實測證據 |
| Mitigated | 風險降低，但沒有消除；剩餘部分寫在「剩餘風險」 |
| Open | 已知、尚未處理 |
| Accepted Risk | 評估後刻意不處理，並寫明理由 |
| Deferred | 決定延後，有重新評估的條件 |
| Not Reproduced | 嘗試重現但沒有成功（不代表不存在） |
| Research Limitation | 研究設計或資料本身的限制，不是程式錯誤 |
| Preventive Hardening | 沒有觀察到實際事故，事先收緊的控制 |

### 公開揭露原則（Responsible Disclosure）

本 repository 是公開專案，因此：

- 已修補的案例只說明原理與**合成環境**中的驗證方法。測試使用 `*.example` 網域、測試權杖與合成身分證字號 `A123456789`。
- 尚未處理的項目，例如情資清單沒有數位簽章，只描述風險類型與現有控制，**不提供利用步驟**。這些項目在 README「已知限制」中本來就已公開。
- 不包含真實秘密、權杖、帳號、個人資料或可直接影響真實部署的設定。
- 沒有任何案例取得 CVE、CVSS 或 CWE 編號。本文不自行指定這些編號，也不宣稱任何安全認證。
- 若日後發現**未修補的高風險**問題，先記在 repo 之外的非公開紀錄，修補後再依本格式補進案例集。

## 總覽

| Case | 原始 ID | 問題 | 狀態 |
|---|---|---|---|
| [SEC-01](#sec-01) | S1 | 登入失敗限制只看帳號，密碼噴灑不會被擋 | Fixed & Verified |
| [SEC-02](#sec-02) | S2 | 稽核雜湊鏈在並行寫入時分叉 | Fixed & Verified |
| [SEC-03](#sec-03) | S3 | 聯防 UI 輪次替其他租戶的發現事項加旗標 | Fixed & Verified |
| [SEC-04](#sec-04) | S4、S5 | 成員管理：未經同意綁定他人帳號、管理者知道成員密碼 | Fixed & Verified |
| [SEC-05](#sec-05) | K1 | 前端 CSP 需要 `'unsafe-inline'` | Fixed & Verified |
| [SEC-06](#sec-06) | K9 | 使用者自訂正規表示式可能造成 ReDoS | Mitigated |
| [SEC-07](#sec-07) | K11 | 擴充功能宣告寬鬆的選用主機權限 | Fixed & Verified |
| [SEC-08](#sec-08) | K6 | 稽核雜湊鏈與資料存在同一資料庫 | Mitigated |
| [SEC-09](#sec-09) | K4 | `.env` 明文秘密與預設值 | Mitigated |
| [SEC-10](#sec-10) | K7 | 裝置權杖以明文存在擴充功能儲存區 | Mitigated |
| [SEC-11](#sec-11) | SF-1 | Service worker 訊息授權太寬 | Fixed & Verified |
| [SEC-12](#sec-12) | SF-2 | 內容腳本讀得到裝置權杖與 API 設定 | Fixed & Verified |
| [SEC-13](#sec-13) | SF-3 | 可設定並使用非本機 HTTP API；請求跟隨轉址 | Fixed & Verified |
| [SEC-14](#sec-14) | SF-4 | 網頁控制的文字經 `Finding.detail` 傳到 Dashboard | Mitigated |
| [SEC-15](#sec-15) | SF-5 | Privacy Shield 的點擊與事件可被網頁偽造 | Fixed & Verified |
| [SEC-16](#sec-16) | SF-6 | 304 分支用舊設定重新裝回封鎖規則 | Fixed & Verified |
| [SEC-17](#sec-17) | — | 165 情資清單沒有數位簽章 | Open |
| [SEC-18](#sec-18) | K3、K5 | 聯防共用 bearer token、速率限制依來源位址 | Accepted Risk |
| [SC-01](#sc-01) | ADR-044 | 依賴套件的安裝腳本預設會執行 | Preventive Hardening |
| [SC-02](#sc-02) | ADR-044 | `esbuild@0.28.2` attestation 在開發機回傳非 JSON | Open |
| [SC-03](#sc-03) | ADR-044 | npm 10.9 缺少 cooldown 等控制，且靜默忽略不支援的設定 | Accepted Risk |
| [SC-04](#sc-04) | ADR-044 | pnpm isolated 模式無法在 exFAT 上安裝 | Deferred |
| [BUG-01](#bug-01) | P1-1 | 改善任務的優先等級一律是 P3 | Fixed & Verified |
| [BUG-02](#bug-02) | — | 正式版 DNR 權限設定錯誤，被測試版掩蓋 | Fixed & Verified |
| [BUG-03](#bug-03) | — | 每次啟動重建 alarm，自動同步可能永遠不觸發 | Fixed & Verified |
| [BUG-04](#bug-04) | SF 附錄 A | Privacy Shield 偵測不到貼上的內容 | Fixed & Verified |
| [BUG-05](#bug-05) | — | popup／設定頁顯示的封鎖狀態與實際規則不一致 | Fixed & Verified |
| [BUG-06](#bug-06) | — | 情資下載中斷時拋出例外 | Fixed & Verified |
| [BUG-07](#bug-07) | ADR-037 | 分析人員可以直接把發現事項標成「已修補」 | Fixed & Verified |
| [BUG-08](#bug-08) | — | 截圖腳本把合成範例標成「授權實際資料」 | Fixed & Verified |
| [ENG-01](#eng-01) | ADR-043 | 凍結的 `rules_version` 依賴 Windows 換行 | Mitigated |
| [ENG-02](#eng-02) | — | Vitest 每次執行都改寫研究結果檔 | Fixed & Verified |
| [ENG-03](#eng-03) | — | PowerShell 5.1 與 `.env` 的 BOM 問題 | Fixed & Verified |
| [ENG-04](#eng-04) | — | 安裝腳本寫死 port，平行環境誤判就緒 | Fixed & Verified |
| [ENG-05](#eng-05) | — | 第一版建置的環境問題（IPv6、依賴分類、compose） | Fixed & Verified |
| [ENG-06](#eng-06) | — | 測試工具本身造成的假失敗 | Fixed & Verified |
| [ENG-07](#eng-07) | ADR-044 | exFAT 工作碟限制 symlink；pnpm 快取預設寫到系統碟 | Accepted Risk |
| [UX-01](#ux-01) | P1-2 | MFA 提示連結對比不足 | Fixed & Verified |
| [UX-02](#ux-02) | P1-3 | 手機版表格溢出、欄位被切掉 | Fixed & Verified |
| [UX-03](#ux-03) | P1-4 | 擴充功能設定頁的表單無障礙 | Fixed & Verified |
| [UX-04](#ux-04) | — | 簡易／專業切換看起來像故障 | Fixed & Verified |
| [UX-05](#ux-05) | P2-2、P2-3 | 原始英文狀態值、404 頁不好復原 | Fixed & Verified |
| [UX-06](#ux-06) | — | 「事件自動回報」與 Privacy Shield 開關容易混淆 | Open |
| [UX-07](#ux-07) | P2-8 部分、P2-1、P2-4～P2-7、P3 | 其餘無障礙與介面項目 | Deferred |
| [UX-08](#ux-08) | — | `password_assignment` 類別在遮罩標籤與本機統計顯示為內部代碼 | Open |
| [RES-01](#res-01) | H2、ADR-022 | 同一作者撰寫資料與規則；組合條件沒有優於文字規則 | Research Limitation |
| [RES-02](#res-02) | ADR-038、ADR-039 | 165 涉詐網域召回極低；仿冒網域規則對熱門網站誤報 | Research Limitation |
| [RES-03](#res-03) | — | AgentDojo：注入規則只認得教科書句型 | Research Limitation |
| [RES-04](#res-04) | ADR-035、ADR-036 | 關鍵字規則無法理解否定語境 | Mitigated |
| [RES-05](#res-05) | A2 | 165 保留集尚未公布、尚未評估 | Research Limitation |
| [RES-06](#res-06) | H1、H3、H7、F1、F2 | 需要真人或人工真值的假設都未驗證 | Research Limitation |
| [RES-07](#res-07) | C2、C3 | 聯防的串通推論與惡意輸入限制 | Research Limitation |

### 數量與狀態

| 分類 | 案例數 | Fixed & Verified | Mitigated | Open | Accepted Risk | Deferred | Research Limitation | Preventive Hardening |
|---|---|---|---|---|---|---|---|---|
| SEC | 18 | 11 | 5 | 1 | 1 | 0 | 0 | 0 |
| SC | 4 | 0 | 0 | 1 | 1 | 1 | 0 | 1 |
| BUG | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 |
| ENG | 7 | 5 | 1 | 0 | 1 | 0 | 0 | 0 |
| UX | 8 | 5 | 0 | 2 | 0 | 1 | 0 | 0 |
| RES | 7 | 0 | 1 | 0 | 0 | 0 | 6 | 0 |
| **合計** | **52** | **29** | **7** | **4** | **3** | **2** | **6** | **1** |

本案例集沒有使用 Not Reproduced。原始紀錄中的「Not Reproduced」與「Design Weakness」寫在各案例內文，例如 SEC-13 的轉址部分。

### 建議閱讀順序

1. **信任邊界**：SEC-11、SEC-12、SEC-15。同一個擴充功能，三種攻擊者能做的事不同。
2. **「測試全過」的假象**：BUG-02、ENG-02。測試版和正式版不一致；測試弄髒研究資料。
3. **競態**：SEC-02、SEC-16。並行與非同步造成的錯誤。
4. **資料正確性**：BUG-01、BUG-07。不是外觀問題，而是會讓使用者做錯決策。
5. **供應鏈**：SC-01～SC-04。控制能擋什麼、不能擋什麼。
6. **研究誠信**：RES-01、RES-02、RES-03。負面結果為什麼要保留。

---

## SEC：系統本身的資安發現

<a id="sec-01"></a>
### SEC-01　登入失敗限制只看帳號，密碼噴灑不會被擋

| 欄位 | 內容 |
|---|---|
| 原始 ID | S1 |
| 日期／版本 | 2026-11-29，自身稽核第一輪；修正 commit `b1d0ab6`，包含在 `v0.1.0-alpha` |
| 分類／狀態 | SEC／Fixed & Verified |
| 問題 | 失敗次數只依帳號計算。同一來源可以對大量帳號各試一次常見密碼，永遠不會被擋 |
| 發現方式 | 逐項讀碼，加上撰寫攻擊情境測試 |
| 影響 | 密碼噴灑（password spraying）可以繞過帳號鎖定 |
| 根因 | 限流的鍵只有帳號，沒有考慮來源維度 |
| 修補 | 新增「同一來源位址（雜湊）」的失敗上限 `CS_LOGIN_IP_MAX_FAILURES`（預設 15 分鐘內 20 次） |
| 回歸測試 | `test_self_security.py::test_password_spraying_from_one_address_is_throttled` |
| 證據 | [SELF_SECURITY_AUDIT 第一輪](SELF_SECURITY_AUDIT.md#第一輪2026-11-29phase-2-m1) |
| 剩餘風險 | 分散式來源仍可繞過（見 SEC-18 的 K5） |
| 觀念 | 限流要從攻擊者的角度選擇維度：帳號、來源、全域。只防暴力破解單一帳號，擋不住噴灑 |

<a id="sec-02"></a>
### SEC-02　稽核雜湊鏈在並行寫入時分叉

| 欄位 | 內容 |
|---|---|
| 原始 ID | S2 |
| 日期／版本 | 2026-11-29；`b1d0ab6`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（完整性）／Fixed & Verified |
| 問題 | 兩筆並行寫入可能讀到同一個「前一筆雜湊」，鏈因此分叉 |
| 發現方式 | 讀碼後以並行測試確認 |
| 影響 | 稽核鏈不再是單一線性序列，驗證結果與事件順序都不可靠 |
| 根因 | 「讀取鏈尾 → 計算 → 寫入」不是原子操作 |
| 修補 | 每次寫入前取得以租戶為鍵的交易層級 advisory lock |
| 回歸測試 | `test_audit_chain_stays_linear_under_concurrent_writes`（4 執行緒 × 10 筆，鏈有效且沒有重複父節點） |
| 證據 | [SELF_SECURITY_AUDIT 第一輪](SELF_SECURITY_AUDIT.md#第一輪2026-11-29phase-2-m1) |
| 剩餘風險 | 擁有資料庫管理者權限者仍可重寫整條鏈（見 SEC-08） |
| 觀念 | 雜湊鏈的安全性取決於寫入是否序列化；「讀後寫」在並行下就是競態 |

<a id="sec-03"></a>
### SEC-03　聯防 UI 輪次替其他租戶的發現事項加旗標

| 欄位 | 內容 |
|---|---|
| 原始 ID | S3 |
| 日期／版本 | 2026-11-29；`b1d0ab6`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（租戶隔離）／Fixed & Verified |
| 問題 | 合成租戶的擁有者從 UI 執行聯防輪次時，ADR-013 的回饋會修改**其他租戶**的發現事項 |
| 發現方式 | 讀碼＋整合測試 |
| 影響 | 跨租戶寫入，違反多租戶隔離 |
| 根因 | 聯防回饋原本以「所有參與企業」為範圍，UI 路徑沿用了模擬器的全域行為 |
| 修補 | UI 輪次只對呼叫者自己的租戶套用回饋；其他企業需自行執行 `client_apply_feedback` |
| 回歸測試 | `test_federation_round_from_ui_does_not_modify_other_tenants` |
| 證據 | [SELF_SECURITY_AUDIT 第一輪](SELF_SECURITY_AUDIT.md#第一輪2026-11-29phase-2-m1)；之後加上 RLS 覆蓋檢查 `test_every_tenant_table_has_rls_or_a_documented_exemption`（第四輪） |
| 剩餘風險 | 4 張表列在 RLS 豁免清單並寫明理由 |
| 觀念 | 研究用模擬器的「上帝視角」程式碼，一旦接到使用者 UI，就變成越權路徑 |

<a id="sec-04"></a>
### SEC-04　成員管理：未經同意綁定他人帳號、管理者知道成員密碼

| 欄位 | 內容 |
|---|---|
| 原始 ID | S4、S5 |
| 日期／版本 | 2026-11-29，自身稽核第三輪（ADR-033）；`ca9520c`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（帳號安全）／Fixed & Verified |
| 問題 | (S4) `POST /api/users` 遇到已存在的電子郵件，會直接把該帳號加入呼叫者的企業，對方不知情。(S5) 舊流程由管理者設定成員密碼 |
| 發現方式 | 帳號流程設計審查 |
| 影響 | 可用於社交工程或混淆；管理者持有他人憑證 |
| 根因 | 「建立使用者」與「加入企業」混成同一個端點；憑證由第三者設定 |
| 修補 | 移除該端點，改為邀請連結；已有帳號者必須輸入自己的密碼才能加入。一次性連結由本人設定密碼，token 只存雜湊、放在網址 `#` 片段、讀取後從網址列移除 |
| 回歸測試 | `test_existing_account_must_prove_ownership_to_join`、`test_invitation_rules`、`test_invitation_flow_member_chooses_own_password`、E2E `account.spec.ts` |
| 證據 | [SELF_SECURITY_AUDIT 第三輪](SELF_SECURITY_AUDIT.md#第三輪2026-11-29帳號安全adr-033)、ADR-033 |
| 剩餘風險 | 沒有強制 MFA 政策、passkey、外洩密碼線上查詢（K2） |
| 觀念 | 加入組織是雙方同意的動作；憑證只能由本人設定 |

<a id="sec-05"></a>
### SEC-05　前端 CSP 需要 `'unsafe-inline'`

| 欄位 | 內容 |
|---|---|
| 原始 ID | K1 |
| 日期／版本 | 2026-11-29 列為已知弱點，同日修正；`c5b80a0`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（XSS 緩解）／Fixed & Verified |
| 問題 | Next.js 預設需要 `script-src 'unsafe-inline'`，CSP 對注入的行內腳本沒有作用 |
| 發現方式 | 稽核時讀取回應標頭 |
| 影響 | 一旦出現 HTML 注入，CSP 無法阻止腳本執行 |
| 根因 | 框架產生的行內腳本沒有帶 nonce |
| 修補 | `src/proxy.ts` 每次請求產生 nonce：`script-src 'self' 'nonce-…' 'strict-dynamic'`，頁面改為動態渲染 |
| 回歸測試 | E2E `security.spec.ts`：每次回應的 nonce 不同；`script-src` 不含 `'unsafe-inline'`；注入的 `<img onerror>` 不執行，並產生 CSP 違規 |
| 證據 | [SELF_SECURITY_AUDIT 第四輪](SELF_SECURITY_AUDIT.md#第四輪2026-11-29可用性與安全強化階段切片-1)；v0.1.3-alpha Docker 驗收再次確認 CSP 標頭 |
| 剩餘風險 | `style-src` 仍保留 `'unsafe-inline'`；`'strict-dynamic'` 依設計允許已信任的腳本再建立腳本 |
| 觀念 | CSP 是第二道防線；nonce 必須每次請求不同，否則等於固定密碼 |

<a id="sec-06"></a>
### SEC-06　使用者自訂正規表示式可能造成 ReDoS

| 欄位 | 內容 |
|---|---|
| 原始 ID | K9 |
| 日期／版本 | 2026-11-29；`c5b80a0`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（可用性攻擊）／Mitigated |
| 問題 | Privacy Shield 允許使用者自訂正規表示式，原本只限制長度與條數，沒有量測最壞情況 |
| 發現方式 | 可用性與安全審查（PRODUCT_USABILITY_REVIEW §8） |
| 影響 | 災難性回溯可讓頁面在使用者輸入時卡住 |
| 根因 | 回溯式 regex 引擎對巢狀量詞的最壞情況是指數時間 |
| 修補 | 靜態拒絕反向參照、前後查找、巢狀重複、超過 2 個不限次數重複、上限 > 100 的樣式；存檔前以惡意輸入實測，超過 10 ms 即拒絕；執行時只掃前 5,000 字，單條超過 50 ms 即停用 |
| 回歸測試 | Vitest `redos.test.ts`：12 個已知危險樣式全部拒絕並附中文原因；5 個企業常見樣式接受，最壞情況 < 10 ms；20,000 字掃描 < 200 ms |
| 證據 | [SELF_SECURITY_AUDIT 第四輪](SELF_SECURITY_AUDIT.md#第四輪2026-11-29可用性與安全強化階段切片-1) |
| 剩餘風險 | 檢查是啟發式的，不是形式證明 |
| 觀念 | 讓使用者輸入「程式」（regex 就是）時，要限制語法、限制輸入長度，並設定執行時間預算 |

<a id="sec-07"></a>
### SEC-07　擴充功能宣告寬鬆的選用主機權限

| 欄位 | 內容 |
|---|---|
| 原始 ID | K11 |
| 日期／版本 | 2026-11-29；`3db77f3`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（最小權限）／Fixed & Verified |
| 問題 | 為了連線使用者設定的 API，選用主機權限包含 `http://*/*`、`https://*/*` |
| 發現方式 | 逐項核對 Chrome Web Store 政策：最小權限也適用選用權限 |
| 影響 | 使用者一旦授權，擴充功能就能存取所有網站 |
| 根因 | 用「讓擴充功能能連任何主機」解決「API 位址由使用者決定」的問題 |
| 修補 | 改為後端只對事件端點開放 CORS；manifest 不再宣告任何寬鬆主機樣式 |
| 回歸測試 | E2E 斷言正式版 manifest 的權限 |
| 證據 | [SELF_SECURITY_AUDIT 第二輪](SELF_SECURITY_AUDIT.md#新增的已知弱點)、PROGRESS 2026-11-29「補強查證」 |
| 剩餘風險 | — |
| 觀念 | 權限問題常可以從伺服器端解決，例如收窄 CORS，不必擴大客戶端權限 |

<a id="sec-08"></a>
### SEC-08　稽核雜湊鏈與資料存在同一資料庫

| 欄位 | 內容 |
|---|---|
| 原始 ID | K6 |
| 日期／版本 | 2026-11-29；`c5b80a0`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（完整性）／Mitigated |
| 問題 | 擁有資料庫管理者權限者可以改一筆紀錄，再重算整條鏈 |
| 發現方式 | 稽核時的威脅分析 |
| 影響 | 資料庫內的鏈驗證仍顯示「通過」，竄改無法被察覺 |
| 根因 | 驗證依據（鏈尾）與被保護的資料在同一個信任範圍內 |
| 修補 | `audit-anchor` 把各企業鏈尾寫到資料庫外的檔案，`audit-verify` 負責比對；稽核頁顯示鏈尾雜湊供複製 |
| 回歸測試 | `test_external_anchor_detects_full_chain_rewrite`（資料庫內檢查通過、外部錨定判定失敗）、`..._deleted_records`、`test_anchor_cli_round_trip` |
| 證據 | [SELF_SECURITY_AUDIT 第四輪](SELF_SECURITY_AUDIT.md#第四輪2026-11-29可用性與安全強化階段切片-1) |
| 剩餘風險 | 需要有人**定期**錨定，並把檔案存在別處；系統無法強制 |
| 觀念 | 完整性證明要放在攻擊者控制範圍之外 |

<a id="sec-09"></a>
### SEC-09　`.env` 明文秘密與預設值

| 欄位 | 內容 |
|---|---|
| 原始 ID | K4 |
| 日期／版本 | 2026-11-29；`c5b80a0`，`v0.1.0-alpha` |
| 分類／狀態 | SEC（秘密管理）／Mitigated |
| 問題 | 資料庫密碼與權杖以明文存在 `.env`，且可能沿用範例檔的預設值 |
| 發現方式 | 自身稽核 |
| 影響 | 主機被入侵就會外洩；沿用預設值等於公開密碼 |
| 根因 | 開發便利優先的部署方式 |
| 修補 | API 啟動時若仍是 `.env.example` 的 `change-me` 值或金鑰長度不足，拒絕啟動；`setup.ps1`／`setup.sh` 產生隨機值 |
| 回歸測試 | `test_placeholder_secrets_are_refused`、`test_app_refuses_to_start_with_placeholder` |
| 證據 | [SELF_SECURITY_AUDIT 第一輪 K4](SELF_SECURITY_AUDIT.md#仍存在未修正的已知弱點風險接受或列入後續) |
| 剩餘風險 | 仍是明文存放；正式部署應改用秘密管理服務 |
| 觀念 | 「拒絕帶著預設秘密啟動」成本很低，卻能擋下最常見的部署錯誤 |

<a id="sec-10"></a>
### SEC-10　裝置權杖以明文存在擴充功能儲存區

| 欄位 | 內容 |
|---|---|
| 原始 ID | K7 |
| 日期／版本 | 2026-11-29 列為已知弱點；切片 5 加入綁定碼；SF-2 再限制存取（`v0.1.2-alpha`） |
| 分類／狀態 | SEC（憑證保存）／Mitigated |
| 問題 | 裝置權杖存在 `chrome.storage.local`，未加密；最初還要以複製貼上方式傳遞長權杖 |
| 發現方式 | 自身稽核第二輪 |
| 影響 | 本機惡意程式可竊取權杖，注入待確認事件。權杖只能寫入，讀取 API 一律回 401 |
| 根因 | 瀏覽器擴充功能沒有作業系統等級的秘密儲存 |
| 修補 | 改以 10 分鐘有效的單次綁定碼交換權杖，長權杖不再經過剪貼簿；SF-2 讓內容腳本讀不到儲存區 |
| 回歸測試 | 擴充功能 E2E（綁定）；SF-2 的 E2E |
| 證據 | [SELF_SECURITY_AUDIT 第二輪 K7](SELF_SECURITY_AUDIT.md#新增的已知弱點)、[SECURITY_FINDINGS SF-2](SECURITY_FINDINGS.md#sf-2內容腳本可以讀到-device-token-與-api-設定) |
| 剩餘風險 | 本機儲存仍未加密；能讀取 Chrome profile 的攻擊者不在防護範圍內 |
| 觀念 | 無法保護儲存時，就縮小權杖能做的事（只寫、可撤銷、有期限） |

<a id="sec-11"></a>
### SEC-11　Service worker 訊息授權太寬

| 欄位 | 內容 |
|---|---|
| 原始 ID | SF-1 |
| 日期／版本 | 2026-11-30，針對 `v0.1.1-alpha` 的定點維護；`57625e2`，修正於 `v0.1.2-alpha` |
| 分類／狀態 | SEC（授權）／Fixed & Verified；Confirmed，前提是 renderer 或內容腳本已被控制 |
| 問題 | `onMessage` 只檢查 `sender.id`，內容腳本因此能送出 popup／options 專用的 `report-tab`、`analyze-active-tab`、`intel-sync` 等訊息 |
| 發現方式 | 外部稽核工具給出 `needs_validation` 線索，先寫最小重現 E2E 才修 |
| 影響 | 被入侵的 AI 網站分頁，可以在使用者沒有點擊的情況下，把其他分頁的分析結果回報到企業 Dashboard |
| 根因 | 把「同一個擴充功能」當成同一個信任等級；內容腳本其實跑在不可信頁面旁邊 |
| 修補 | 以 `sender.url` 是否以 `chrome.runtime.getURL("")` 開頭判斷是不是擴充功能頁；內容腳本只能送 `privacy-config` 與 `privacy-event` |
| 回歸測試 | E2E `SF-1: a content-script sender cannot use popup/options-only messages`（修正前 `report-tab` 回 `ok:true`，修正後被拒、沒有送出請求） |
| 證據 | [SECURITY_FINDINGS SF-1](SECURITY_FINDINGS.md#sf-1service-worker-的訊息授權太寬)；CI 每次執行 `security.spec.ts` |
| 剩餘風險 | 已被控制的內容腳本仍可在 SF-5 的限制內送出 `privacy-event` |
| 觀念 | 擴充功能有多個 context，各自信任等級不同；授權要看「誰送的」，不是「哪個擴充功能送的」 |

<a id="sec-12"></a>
### SEC-12　內容腳本讀得到裝置權杖與 API 設定

| 欄位 | 內容 |
|---|---|
| 原始 ID | SF-2 |
| 日期／版本 | 2026-11-30；`57625e2`，`v0.1.2-alpha` |
| 分類／狀態 | SEC（秘密暴露）／Fixed & Verified；Confirmed，前提是攻擊者 B 或 C |
| 問題 | Chrome 預設允許內容腳本存取 `storage.local`；內容腳本讀取整份設定，包含權杖與 `apiBase` |
| 發現方式 | 外部稽核線索，加上 E2E 在 isolated world 執行 `chrome.storage.local.get` |
| 影響 | 權杖外洩；改寫 `apiBase` 後，權杖會被送到攻擊者的位址 |
| 根因 | 依賴平台預設值；內容腳本取得了超出需要的設定 |
| 修補 | `storage.local.setAccessLevel(TRUSTED_CONTEXTS)`；內容腳本改用訊息，只拿 `{enabled, customRules}` |
| 回歸測試 | E2E `SF-2`：修正後得到 `Access to storage is not allowed from this context.` |
| 證據 | [SECURITY_FINDINGS SF-2](SECURITY_FINDINGS.md#sf-2內容腳本可以讀到-device-token-與-api-設定)、[真實 Chrome 驗收 4.6](CHROME_SECURITY_REGRESSION.md#2026-11-30-驗收結果) |
| 剩餘風險 | 若 `setAccessLevel` 失敗（舊版 Chrome），會靜默回到預設行為，UI 不會顯示 |
| 觀念 | 最小化資料傳遞：給內容腳本「它需要的欄位」，不是「整份設定」 |

<a id="sec-13"></a>
### SEC-13　可設定並使用非本機 HTTP API；請求跟隨轉址

| 欄位 | 內容 |
|---|---|
| 原始 ID | SF-3 |
| 日期／版本 | 2026-11-30；`57625e2`，`v0.1.2-alpha` |
| 分類／狀態 | SEC（傳輸安全）／Fixed & Verified。HTTP 部分為 Confirmed；轉址部分為 Design Weakness，沒有觀察到外洩 |
| 問題 | 設定頁接受任何能解析的網址；配對、同步、回報三種帶憑證的請求都會跟隨轉址 |
| 發現方式 | 外部稽核線索；Vitest＋E2E（非 loopback HTTP、302 轉址） |
| 影響 | 明文 HTTP 下，配對碼、權杖與情資清單可能被竊聽或竄改 |
| 根因 | 輸入驗證只檢查格式，不檢查安全屬性；fetch 預設跟隨轉址 |
| 修補 | `lib/apibase.ts`：https 一律允許，http 只允許 `127.0.0.1`、`localhost`、`[::1]`（hostname 完全相符）；每個請求都加 `redirect:"error"`；設定頁不儲存不安全的網址 |
| 回歸測試 | Vitest 13 項 `apiBaseProblem`；E2E：非 loopback HTTP 回 `ok:false`，轉址情境 `/stolen` 收到 0 個請求（修正前 2 個） |
| 證據 | [SECURITY_FINDINGS SF-3](SECURITY_FINDINGS.md#sf-3可以設定並使用非本機的-http-api)、[真實 Chrome 驗收 §1–2](CHROME_SECURITY_REGRESSION.md#2026-11-30-驗收結果) |
| 剩餘風險 | 設定頁 UI 的限制沒有 E2E（只有函式測試與手動驗收）；HTTPS 下清單完整性仍只靠 TLS（SEC-17） |
| 觀念 | 「沒有觀察到外洩」不等於安全：轉址沒有外洩，是因為 Chrome 移除了 `Authorization`，不是程式設計正確 |

<a id="sec-14"></a>
### SEC-14　網頁控制的文字經 `Finding.detail` 傳到 Dashboard

| 欄位 | 內容 |
|---|---|
| 原始 ID | SF-4 |
| 日期／版本 | 2026-11-30；`57625e2`，`v0.1.2-alpha` |
| 分類／狀態 | SEC（不可信資料流）／Mitigated。擴充功能端 Confirmed；Dashboard 端如何呈現 **Unverified** |
| 問題 | URL 分析對 host 做 `decodeURIComponent`，網頁自選的文字（最多 200 字）因此能進入 `findings[].detail`，再被後端存進 evidence |
| 發現方式 | 外部稽核線索；Vitest |
| 影響 | 攻擊者可在企業 Dashboard 的證據欄位植入誤導性文字，例如假裝成給分析師的指示 |
| 根因 | 解碼後的值沒有再確認「它還是主機名稱」 |
| 修補 | `hostLabel()`：只有像主機名稱或 IP 的字串才原樣放入，其他換成固定字樣；偵測結果不變 |
| 回歸測試 | `security.test.ts` 的 SF-4 三項 |
| 證據 | [SECURITY_FINDINGS SF-4](SECURITY_FINDINGS.md#sf-4網頁控制的內容經由-findingdetail-傳到-dashboard) |
| 剩餘風險 | 只處理了 3 個以 host 為來源的 detail，其他來源沒有逐一重審；Dashboard 端的渲染沒有實測；`detail` 仍是自由文字欄位 |
| 觀念 | 不可信資料會沿著系統流動；修補入口時，也要標明出口端還沒驗證 |

<a id="sec-15"></a>
### SEC-15　Privacy Shield 的點擊與事件可被網頁偽造

| 欄位 | 內容 |
|---|---|
| 原始 ID | SF-5 |
| 日期／版本 | 2026-11-30；`57625e2`，`v0.1.2-alpha` |
| 分類／狀態 | SEC（事件完整性）／Fixed & Verified；Confirmed（一般網頁 JS 即可做到） |
| 問題 | 警示框使用 open shadow root，點擊與 input 沒有檢查 `isTrusted`；`site` 由內容腳本自填；service worker 不驗證 schema |
| 發現方式 | 外部稽核線索；E2E 在 page main world 派發合成事件 |
| 影響 | 惡意網頁可在 Dashboard 灌入假的「員工把敏感資料輸入 AI」事件，並冒用其他網站名稱 |
| 根因 | 把 DOM 事件當成使用者意圖；接收端沒有驗證 |
| 修補 | 內容腳本要求 `e.isTrusted`；service worker 驗證 schema，`site` 改由 `sender.url` 推導；每個分頁每 10 分鐘最多 10 筆；模組停用時拒絕 |
| 回歸測試 | E2E `SF-5`、`SF-1/SF-5`：合成點擊 0 筆事件；偽造 `site`、非法 `rules`／`counts` 被拒 |
| 證據 | [SECURITY_FINDINGS SF-5](SECURITY_FINDINGS.md#sf-5privacy-shield-的點擊和事件可被網頁偽造)、[真實 Chrome 驗收 4.3](CHROME_SECURITY_REGRESSION.md#2026-11-30-驗收結果)（Console `.click()` 無效，滑鼠點擊有效） |
| 剩餘風險 | 已被控制的 renderer 仍可在限流內送出格式合法的假事件；限流存在記憶體，service worker 重啟就歸零；覆蓋誘騙產生的點擊是 trusted 的 |
| 觀念 | Shadow DOM 不是安全邊界，open 或 closed 都一樣；真正的控制在 `isTrusted` 與接收端驗證 |

<a id="sec-16"></a>
### SEC-16　304 分支用舊設定重新裝回封鎖規則

| 欄位 | 內容 |
|---|---|
| 原始 ID | SF-6 |
| 日期／版本 | 2026-11-30（自查）；`57625e2`，`v0.1.2-alpha` |
| 分類／狀態 | SEC（正確性／使用者信任）／Fixed & Verified |
| 問題 | 同步開始時讀到的設定，在 304 回應時被拿來套用；`applyBlocking` 也沒有序列化 |
| 發現方式 | 讀碼時發現註解寫「會重新讀取目前設定」，但程式沒有這麼做 |
| 影響 | 使用者在同步途中關閉封鎖，規則卻在背景被裝回去，違反「關閉後立即移除」的承諾 |
| 根因 | 非同步流程中使用過期的快照，屬於 time-of-check／time-of-use 類型的競態 |
| 修補 | `applyBlocking` 經由 promise queue 序列化；不帶參數時，在 queue 內讀取目前設定；所有呼叫點都改為不帶參數 |
| 回歸測試 | E2E `SF-6`（暫停 304 回應的期間關閉封鎖：修正前規則數 1，修正後 0）；`lifecycle.spec` 11 項 |
| 證據 | [SECURITY_FINDINGS SF-6](SECURITY_FINDINGS.md#sf-6syncintel-的-304-分支使用過期設定可能重新啟用封鎖)、[真實 Chrome 驗收 §3](CHROME_SECURITY_REGRESSION.md#2026-11-30-驗收結果) |
| 剩餘風險 | 序列化只在單一 service worker 實例內有效；直接改 storage 的寫入路徑不會觸發重新對齊 |
| 觀念 | 註解與程式不一致本身就是線索；競態要用可控的延遲重現，不能靠運氣 |

<a id="sec-17"></a>
### SEC-17　165 情資清單沒有數位簽章

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（SELF_SECURITY_AUDIT 第五輪、SF-3 剩餘限制、README 已知限制） |
| 日期／版本 | 2026-11-29 記錄，至 `main@19b13a6` 仍未處理 |
| 分類／狀態 | SEC（完整性）／Open |
| 問題 | 擴充功能以 sha256 與數量驗證清單，但雜湊與清單來自同一份回應 |
| 發現方式 | 設計審查 |
| 影響 | 伺服器被入侵時可以推送假清單，造成誤擋。清單只能產生封鎖規則，不能讀取頁面或重新導向 |
| 根因 | 沒有獨立於傳輸通道的簽章與金鑰 |
| 修補 | 尚未處理；過期時只提示、不停用封鎖 |
| 回歸測試 | 現有 `intel.test.ts` 只驗證截斷與竄改（雜湊不符）會被拒 |
| 證據 | [SELF_SECURITY_AUDIT 第五輪](SELF_SECURITY_AUDIT.md#第五輪2026-11-29外部評估與實務防護改善adr-040041) |
| 剩餘風險 | 如上。依揭露原則，這裡不描述具體利用方式 |
| 觀念 | 雜湊和清單來自同一份回應時，雜湊只能證明「收到的內容與同一來源宣稱的一致」，可以發現傳輸截斷或部分竄改；但能改清單的來源也能同時改雜湊。要防來源本身被冒用或入侵，需要獨立於該回應的信任依據，例如以事先內建的公鑰驗證簽章 |

<a id="sec-18"></a>
### SEC-18　聯防共用 bearer token、速率限制依來源位址

| 欄位 | 內容 |
|---|---|
| 原始 ID | K3、K5 |
| 日期／版本 | 2026-11-29 記錄 |
| 分類／狀態 | SEC／Accepted Risk |
| 問題 | (K3) 聯防節點共用 bearer token，沒有 mTLS。(K5) 速率限制存在資料庫並依來源位址計算 |
| 發現方式 | 自身稽核 |
| 影響 | (K3) 在同主機模擬中可以冒充參與者。(K5) 分散式來源可以繞過；反向代理後若設定錯誤，所有人會被視為同一個來源 |
| 根因 | 聯防是研究原型（ADR-021）；K5 是常見的部署取捨 |
| 決策理由 | 聯防只在單機模擬（THREAT_MODEL T20）；uvicorn 已啟用 proxy headers，正式部署需正確設定信任代理 |
| 回歸測試 | — |
| 證據 | [SELF_SECURITY_AUDIT 第一輪](SELF_SECURITY_AUDIT.md#仍存在未修正的已知弱點風險接受或列入後續) |
| 剩餘風險 | 如上；不能直接用於真實多方部署 |
| 觀念 | Accepted Risk 必須寫明「在什麼前提下接受」，前提改變就要重新評估 |

---

## SC：軟體供應鏈

<a id="sc-01"></a>
### SC-01　依賴套件的安裝腳本預設會執行

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-044 |
| 日期／版本 | 2026-11-30；PR [#2](https://github.com/Johnnnny0823/CyberShield/pull/2)（`cb1c62a`、`a7119ab`），merge `19b13a6`，**main（Unreleased）**，不屬於任何已發布 tag |
| 分類／狀態 | SC／Preventive Hardening（沒有觀察到惡意套件） |
| 問題 | `npm ci` 預設會執行依賴套件的 preinstall、install、postinstall 腳本。目前只有 extension 的 `esbuild`（以及只在 macOS 用的 `fsevents`）有安裝腳本 |
| 發現方式 | 套件管理器評估：盤點 lockfile 的 `hasInstallScript`，再用本機合成套件實測 |
| 影響 | 被入侵的套件可以在安裝當下執行任意程式，在 CI 與開發機上都一樣 |
| 根因 | npm 10.9 的預設行為 |
| 修補 | `frontend/.npmrc`、`extension/.npmrc` 設定 `ignore-scripts=true`；CI 與 Dockerfile 在 `npm ci` 前斷言 `npm config get ignore-scripts` 為 `true`；CI 執行 `npm audit signatures`（兩個專案都是阻擋步驟） |
| 回歸測試 | 本機與 CI 的完整建置與測試；esbuild 停用腳本後仍能運作（Windows 上它的安裝腳本只做版本驗證） |
| 證據 | [PACKAGE_MANAGER_SECURITY_EVALUATION](PACKAGE_MANAGER_SECURITY_EVALUATION.md)、ADR-044；CI run [46443773605](https://github.com/Johnnnny0823/CyberShield/actions/runs/46443773605)（PR）、[46445611725](https://github.com/Johnnnny0823/CyberShield/actions/runs/46445611725)（main） |
| 剩餘風險 | **限制安裝腳本不能阻止套件在 import、建置、測試或執行時的惡意行為**；簽章與 provenance 只證明發布來源，不證明內容安全 |
| 觀念 | 先確認控制「擋住哪一個階段」，再說它提供了什麼保護 |

<a id="sc-02"></a>
### SC-02　`esbuild@0.28.2` 的 attestation 在開發機回傳非 JSON

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-044 |
| 日期／版本 | 2026-11-30，評估期間 |
| 分類／狀態 | SC／Open（環境相關異常，根因尚未確認） |
| 問題 | registry 對 `esbuild@0.28.2` 公布了 provenance；但從開發機取得它的 attestation URL 時，固定回傳 HTTP 200 `text/plain "OK"`，npm 10.9 因此以 `FETCH_ERROR` 中止整個 `npm audit signatures` |
| 發現方式 | 把 `npm audit signatures` 加進 CI 前，先在本機試跑 |
| 影響 | 在開發機上，extension 的簽章驗證無法完成 |
| 根因 | **未確認**。同一天在 GitHub Actions 上驗證成功（48 個套件有 verified registry signatures、25 個有 verified attestations），開發機重試仍然失敗，因此推測與網路路徑或環境有關 |
| 決策 | 一開始在 CI 設為非阻擋；確認 CI 能成功驗證後，改為阻擋（`a7119ab`）。若再次失敗：保留日誌、停止合併、調查，不得恢復全面性的 `continue-on-error` |
| 回歸測試 | CI 每次執行 `npm audit signatures` |
| 證據 | [評估文件](PACKAGE_MANAGER_SECURITY_EVALUATION.md)、ADR-044、PROGRESS 2026-11-30 |
| 剩餘風險 | 不能視為 registry 已永久修正 |
| 觀念 | 安全檢查本身也會失敗。「失敗就放行」（fail-open）是一個政策決定，必須明寫，不能為了讓 CI 變綠而默默採用 |

<a id="sc-03"></a>
### SC-03　npm 10.9 缺少 cooldown 等控制，且靜默忽略不支援的設定

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-044 |
| 日期／版本 | 2026-11-30 |
| 分類／狀態 | SC／Accepted Risk |
| 問題 | npm 10.9 沒有最小發布期（cooldown）、沒有逐套件的腳本允許清單、不阻擋 URL／git 子依賴、沒有信任降級防護。`--min-release-age`、`allowScripts`、`--allow-remote` 會被**靜默忽略** |
| 發現方式 | 用本機合成套件逐項實測：例如 `--min-release-age` 實測仍裝到最新版，`allowScripts` 欄位實測仍會執行腳本 |
| 影響 | 剛發布的被入侵版本，可能在被發現前就被安裝 |
| 根因 | 工具版本的能力限制 |
| 決策理由 | 加權評估後保留 npm（Hardened npm 4.10；Hardened pnpm hoisted 3.93）。差距小，而且對評分假設敏感。只使用 10.9 確實支援的設定；cooldown 改用 PR 流程規則：預設只採發布滿 7 天的版本，安全例外須附 GHSA／CVE、只釘精確版本，並由擁有者核准 |
| 回歸測試 | — |
| 證據 | [評估文件](PACKAGE_MANAGER_SECURITY_EVALUATION.md)、ADR-044 |
| 剩餘風險 | 流程規則靠人遵守，工具不會強制 |
| 觀念 | 不支援的設定被靜默忽略，比直接報錯更危險；採用任何設定前都要實測它真的生效 |

<a id="sc-04"></a>
### SC-04　pnpm isolated 模式無法在 exFAT 上安裝

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-044 |
| 日期／版本 | 2026-11-30 |
| 分類／狀態 | SC／Deferred |
| 問題 | 開發工作碟是 exFAT，不支援 symlink、junction、hardlink；pnpm 預設的 isolated linker 安裝失敗 |
| 發現方式 | 在隔離的 worktree 實測 pnpm |
| 影響 | 只能使用 hoisted 模式，失去 pnpm 最重要的遞移依賴隔離（防 phantom dependency） |
| 根因 | 檔案系統能力限制 |
| 決策 | pnpm 延後採用。hoisted 模式下，pnpm 的安裝政策都已實測生效：腳本阻擋、exotic 子依賴阻擋、release age、integrity。信任降級情境**未實測** |
| 回歸測試 | — |
| 證據 | [評估文件](PACKAGE_MANAGER_SECURITY_EVALUATION.md)（含重新評估條件） |
| 剩餘風險 | 重新評估條件：開發環境離開 exFAT、需要安裝時強制的 cooldown，或評估新版 npm |
| 觀念 | 工具的安全宣稱有前提；在你的環境中，前提不一定成立 |

---

## BUG：功能缺陷

<a id="bug-01"></a>
### BUG-01　改善任務的優先等級一律是 P3

| 欄位 | 內容 |
|---|---|
| 原始 ID | P1-1 |
| 日期／版本 | 2026-11-30 UI/UX 審查發現；`df1df7b`，修正於 `v0.1.3-alpha`；開發資料庫回填 run `db1110e8aa1f` |
| 分類／狀態 | BUG（資料正確性）／Fixed & Verified |
| 問題 | 同一筆發現事項在列表是 P2，對應的改善任務卻是 P3 |
| 發現方式 | UI/UX 審查比對兩頁截圖，再核對程式 |
| 影響 | 依任務頁排序處理時，嚴重度高的任務看起來和低的一樣；這是核心流程的資料錯誤，不只是外觀問題 |
| 根因 | 已核對程式：`priority_for` 用 `P([1-5])` 比對 `rank_key`，但 `rank_key` 是數字開頭，永遠比對不到，所以一律回傳預設值 `"P3"` |
| 修補 | 新增 `priority_from_rank_key()`，任務與發現事項 API 共用同一個對照；`fix-task-priority` 預設 Dry Run，`--apply` 逐筆寫入稽核，`--rollback` 可還原；人工改過或已結案的任務不覆寫。開發資料庫回填 2 筆（P3→P2） |
| 回歸測試 | 單元測試（修正前 P1／P2／P4／P5 全部回傳 P3）；整合測試涵蓋多租戶、冪等、回滾 |
| 證據 | [UI_UX_REVIEW](UI_UX_REVIEW_2026-11-30.md) §3、§6.1；[v0.1.3-alpha 驗收](RELEASE_ACCEPTANCE_v0.1.3-alpha.md) §3.1 |
| 剩餘風險 | — |
| 觀念 | 資料修正要能預覽、留稽核紀錄、能回滾，而且不能蓋掉人工決策 |

<a id="bug-02"></a>
### BUG-02　正式版 DNR 權限設定錯誤，被測試版掩蓋

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（SELF_SECURITY_AUDIT 第六輪） |
| 日期／版本 | 2026-11-30 發行前驗收發現；`v0.1.0-alpha` 有此問題；`6ca74bf`，修正於 `v0.1.1-alpha` |
| 分類／狀態 | BUG（發行阻斷）／Fixed & Verified |
| 問題 | 正式版 manifest 把 `declarativeNetRequest` 放在 `optional_permissions`，Chrome 不允許，`permissions.request` 因此失敗；設定頁還會把勾選框重設為關閉 |
| 發現方式 | 發行前驗收 |
| 影響 | 正式版使用者**根本無法啟用自動封鎖**，而且只會以為沒有成功 |
| 根因 | 測試版把這個權限列為必要以便自動化，所有 E2E 都只跑測試版；正式版的 manifest 檢查讀的是舊的 `dist/manifest.json` |
| 修補 | 兩版都列為必要權限，功能預設關閉，啟用需勾選並確認（ADR-040 修訂）；`test:e2e` 先建置兩個版本 |
| 回歸測試 | E2E 斷言測試版與正式版權限完全相同；新增 11 項封鎖生命週期 E2E（`lifecycle.spec.ts`） |
| 證據 | [SELF_SECURITY_AUDIT](SELF_SECURITY_AUDIT.md) 第六輪 |
| 剩餘風險 | 真實 Chrome 的權限警告文字、商店審查與商店更新流程未驗證 |
| 觀念 | 測試要跑在「會出貨的那一份」上；測試專用設定越多，掩蓋正式版錯誤的機會越大 |

<a id="bug-03"></a>
### BUG-03　每次啟動重建 alarm，自動同步可能永遠不觸發

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（SELF_SECURITY_AUDIT 第六輪「同輪其他修正」） |
| 日期／版本 | 2026-11-30；修正於 `v0.1.1-alpha` |
| 分類／狀態 | BUG／Fixed & Verified |
| 問題 | Service worker 每次啟動都重建 12 小時 alarm，下次同步時間一直往後推 |
| 發現方式 | 發行前驗收 |
| 影響 | 經常重啟的 worker 可能永遠不同步，清單逐漸過期 |
| 根因 | MV3 的 service worker 會頻繁啟停，初始化程式不能假設只執行一次 |
| 修補 | 只在 alarm 不存在時建立 |
| 回歸測試 | E2E：重跑啟動程式後，`scheduledTime` 不變 |
| 證據 | [SELF_SECURITY_AUDIT](SELF_SECURITY_AUDIT.md) 第六輪 |
| 剩餘風險 | — |
| 觀念 | 初始化程式要冪等 |

<a id="bug-04"></a>
### BUG-04　Privacy Shield 偵測不到貼上的內容

| 欄位 | 內容 |
|---|---|
| 原始 ID | SECURITY_FINDINGS 附錄 A |
| 日期／版本 | 2026-11-30 真實 Chrome 驗收時發現；`4155995`，修正於 `v0.1.2-alpha` |
| 分類／狀態 | BUG（偵測缺口）／Fixed & Verified |
| 問題 | 在 chatgpt.com 打字會跳出警示，**貼上**的合成身分證字號卻不會 |
| 發現方式 | 擁有者手動驗收；在真實 Chrome 的內容腳本 context 監聽事件，貼上時收不到 `input` |
| 影響 | 金鑰、個資最常用貼上的方式送進 AI，卻完全沒有警示 |
| 根因 | 已實測確認：ProseMirror 自行處理 `paste` 再插入文字，不會發出 `input` 事件 |
| 修補 | 另外監聽 trusted 的 `paste` 事件，300 ms 後檢查所屬的輸入框；網頁偽造的 paste 會被忽略 |
| 回歸測試 | 富文字編輯器貼上的 E2E；暫時拿掉監聽後，測試確實失敗 |
| 證據 | [SECURITY_FINDINGS](SECURITY_FINDINGS.md) 附錄 A；[CHROME_SECURITY_REGRESSION](CHROME_SECURITY_REGRESSION.md) 步驟 4.4（擁有者回報通過） |
| 剩餘風險 | 拖放進來的文字、`<input type=text>` 仍偵測不到；其他 AI 網站沒有逐一實測 |
| 觀念 | 自動化測試用的是你想像中的編輯器；真實網站的事件模型可能完全不同 |

<a id="bug-05"></a>
### BUG-05　popup／設定頁顯示的封鎖狀態與實際規則不一致

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（SELF_SECURITY_AUDIT 第六輪） |
| 日期／版本 | 2026-11-30；修正於 `v0.1.1-alpha` |
| 分類／狀態 | BUG（狀態顯示）／Fixed & Verified |
| 問題 | popup 只看設定值就顯示「已啟用自動封鎖」；規則建立失敗時，設定頁仍顯示「已儲存」 |
| 發現方式 | 發行前驗收 |
| 影響 | 使用者以為受到保護，實際上沒有 |
| 根因 | UI 顯示的是「意圖」（設定值），不是「實際狀態」（規則數） |
| 修補 | popup 讀取實際規則數；設定與規則不一致時顯示警告；設定頁顯示實際狀態與失敗原因 |
| 回歸測試 | Vitest＋E2E（規則建立失敗時的回報） |
| 證據 | [SELF_SECURITY_AUDIT](SELF_SECURITY_AUDIT.md) 第六輪 |
| 剩餘風險 | — |
| 觀念 | 安全功能的狀態顯示要反映實際生效的控制 |

<a id="bug-06"></a>
### BUG-06　情資下載中斷時拋出例外

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（SELF_SECURITY_AUDIT 第六輪） |
| 日期／版本 | 2026-11-30；修正於 `v0.1.1-alpha` |
| 分類／狀態 | BUG（錯誤處理）／Fixed & Verified |
| 問題 | 下載中斷（JSON 解析失敗）會拋出例外 |
| 發現方式 | 補寫更新失敗情境的 E2E |
| 影響 | 同步失敗時沒有可理解的訊息 |
| 根因 | 只處理成功路徑 |
| 修補 | 回報「下載中斷或格式錯誤」；所有更新失敗都保留上一份已驗證的清單與封鎖規則 |
| 回歸測試 | E2E：網路錯誤、401、404、雜湊不符、下載中斷 |
| 證據 | [CHANGELOG](../CHANGELOG.md) v0.1.1-alpha |
| 剩餘風險 | — |
| 觀念 | 安全更新失敗時，預設應保留上一份已知良好的狀態 |

<a id="bug-07"></a>
### BUG-07　分析人員可以直接把發現事項標成「已修補」

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-037（PRODUCT_USABILITY_REVIEW §1） |
| 日期／版本 | 2026-11-29；`4d39e1f`、`5ad272f`，`v0.1.0-alpha` |
| 分類／狀態 | BUG（流程完整性）／Fixed & Verified |
| 問題 | `PATCH /api/findings/{id}/status` 允許分析人員直接把狀態改成「已修補」，等於勾選就算修好 |
| 發現方式 | 可用性與安全審查 |
| 影響 | 沒修好的弱點會從清單消失 |
| 根因 | 狀態欄位把「宣稱」和「證明」混在一起 |
| 修補 | 「已修補」只能由重新掃描驗證產生；無法重新掃描的項目改為「已處置」，需要第二人確認；手動設定回 409（ADR-037）。之後 ADR-041 加入單人企業冷卻後自我確認，並標示「未經獨立驗證」 |
| 回歸測試 | `test_remediation.py`、E2E `remediation.spec.ts` |
| 證據 | [PRODUCT_USABILITY_REVIEW](PRODUCT_USABILITY_REVIEW.md) §1、ADR-037、ADR-041 |
| 剩餘風險 | 單人企業的自我確認不是獨立驗證 |
| 觀念 | 「完成」需要證據；流程設計本身就是安全控制 |

<a id="bug-08"></a>
### BUG-08　截圖腳本把合成範例標成「授權實際資料」

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（PROGRESS 2026-11-29「推上 GitHub、README 畫面預覽」） |
| 日期／版本 | 2026-11-29 |
| 分類／狀態 | BUG（資料來源標示）／Fixed & Verified |
| 問題 | 截圖腳本第一版用預設的「授權實際資料」送出合成釣魚範例 |
| 發現方式 | 檢查截圖內容 |
| 影響 | 畫面上的資料來源標示與事實不符，會影響研究誠信 |
| 根因 | 自動化腳本沿用表單預設值 |
| 修補 | 改為明確選擇「合成資料」後重拍。本機 Docker 示範庫因此留有 2 筆標示錯誤的分析，只存在本機 |
| 回歸測試 | — （重拍後人工檢查） |
| 證據 | [PROGRESS](PROGRESS.md) 2026-11-29 |
| 剩餘風險 | — |
| 觀念 | 自動化腳本不要依賴表單預設值，尤其是資料來源這類欄位 |

---

## ENG：工程、建置與相容性

<a id="eng-01"></a>
### ENG-01　凍結的 `rules_version` 依賴 Windows 換行

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-043 |
| 日期／版本 | 2026-11-30 建立 CI 時發現；PR [#1](https://github.com/Johnnnny0823/CyberShield/pull/1)（`e6a911c`、`6326885`），merge `43c680e`，main（Unreleased） |
| 分類／狀態 | ENG（可重現性）／Mitigated |
| 問題 | `holdout.py` 直接對規則檔的原始位元組計算 SHA-256。凍結值 `70b2c99eeeb931ef` 對應的是規則檔以 CRLF 換行時的位元組；git 內存與 `.gitattributes`（`eol=lf`）產生的檢出是 LF，所以全新 clone（任何作業系統）算出 `794f02bff4035b2d`，`holdout.py` 會拒絕執行 |
| 發現方式 | 第一次在 Linux runner 上跑研究凍結檢查 |
| 影響 | 只有當規則檔內容與 tag 相同、且換行為 CRLF 時，`holdout.py` 算出的值才會等於凍結值。原本的 Windows 工作區符合這個條件；其他環境需要先讓規則檔成為相同內容的 CRLF 版本，否則會被拒絕 |
| 根因 | 已實測確認：把 tag 上的規則檔轉成 CRLF 後，雜湊恰為凍結值，規則內容沒有變 |
| 修補 | CI 檢查改用換行正規化後比對內容，並驗證 tag `v0.1.0-alpha` 指向 `590787d`；`holdout.py` 與凍結紀錄**不修改** |
| 回歸測試 | `check_research_freeze.py`：竄改規則或資料集、移動 tag，都會失敗 |
| 證據 | [ENGINEERING_MODERNIZATION](ENGINEERING_MODERNIZATION.md) §2.1、ADR-043 |
| 剩餘風險 | `holdout.py` 本身仍是逐位元組計算，相容條件如上（相同內容＋CRLF）；若要改變雜湊方式須另立 ADR，且不得在看過保留集結果後決定 |
| 觀念 | 「內容雜湊」要先定義正規化；研究凍結期間，連修 bug 都要考慮是否影響結果的可信度 |

<a id="eng-02"></a>
### ENG-02　Vitest 每次執行都改寫研究結果檔

| 欄位 | 內容 |
|---|---|
| 原始 ID | — |
| 日期／版本 | 2026-11-30；修正於 `v0.1.1-alpha` |
| 分類／狀態 | ENG（研究資料完整性）／Fixed & Verified |
| 問題 | 延遲測試會覆寫 `docs/results/h8_extension_latency.json`，也就是 RESULTS 引用的數字 |
| 發現方式 | 每次跑完測試，`git status` 都不乾淨 |
| 影響 | 研究結果會被一般測試悄悄改掉 |
| 根因 | 測試輸出與研究產出共用同一路徑 |
| 修補 | 一般測試寫到 `extension/test-output/`；只有 `npm run exp:h8` 會寫入研究結果 |
| 回歸測試 | 跑完 Vitest 後 `git status` 乾淨 |
| 證據 | [SELF_SECURITY_AUDIT](SELF_SECURITY_AUDIT.md) 第六輪、[CHANGELOG](../CHANGELOG.md) v0.1.1-alpha |
| 剩餘風險 | — |
| 觀念 | 測試不能有副作用寫入版控中的研究資料 |

<a id="eng-03"></a>
### ENG-03　PowerShell 5.1 與 `.env` 的 BOM 問題

| 欄位 | 內容 |
|---|---|
| 原始 ID | — |
| 日期／版本 | 2026-11-29（切片 5） |
| 分類／狀態 | ENG（跨平台相容）／Fixed & Verified |
| 問題 | Windows PowerShell 5.1 把無 BOM 的 UTF-8 腳本當成 Big5 讀取，導致語法錯誤；但產生的 `.env` 若帶 BOM，docker compose 會讀錯第一個變數 |
| 發現方式 | 在 Windows 上實測 `setup.ps1` |
| 影響 | 安裝腳本在部分 Windows 上無法執行；或執行後設定讀不到 |
| 根因 | 兩個工具對 BOM 的預期相反 |
| 修補 | 腳本存為含 BOM 的 UTF-8；產生的 `.env` 不含 BOM |
| 回歸測試 | 安裝腳本測試（兩者都有測試） |
| 證據 | [PROGRESS](PROGRESS.md) 2026-11-29「切片 5」 |
| 剩餘風險 | `setup.ps1` 只在本機驗證 |
| 觀念 | 編碼問題要分「誰讀這個檔」逐一確認 |

<a id="eng-04"></a>
### ENG-04　安裝腳本寫死 port，平行環境誤判就緒

| 欄位 | 內容 |
|---|---|
| 原始 ID | — |
| 日期／版本 | 2026-11-30；`798eb2f`，修正於 `v0.1.1-alpha` |
| 分類／狀態 | ENG／Fixed & Verified |
| 問題 | `setup.ps1`／`setup.sh` 的健康檢查寫死 `:8000`／`:3000` |
| 發現方式 | 全新安裝驗收時使用獨立的 compose 專案 |
| 影響 | 會檢查到另一套已在執行的服務，誤判就緒 |
| 根因 | 假設只有一套環境 |
| 修補 | 改用 `docker compose port` 取得本專案實際的 port |
| 回歸測試 | 全新安裝驗收 |
| 證據 | [CHANGELOG](../CHANGELOG.md) v0.1.1-alpha |
| 剩餘風險 | — |
| 觀念 | 健康檢查要確認「我啟動的那一個」 |

<a id="eng-05"></a>
### ENG-05　第一版建置的環境問題

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（PROGRESS 2026-11-28「過程中發現並修正的問題」） |
| 日期／版本 | 2026-11-28 |
| 分類／狀態 | ENG／Fixed & Verified |
| 問題 | (1) `localhost` 先嘗試 IPv6，連資料庫延遲約 5 秒；(2) httpx 被放在 dev 依賴，API 容器啟動失敗；(3) compose `profiles` 經 YAML anchor 合併後沒有生效；(4) 測試讀到 `.env` 中的 Docker 節點網址；(5) `with_loader_criteria` 搭配 lambda 失敗；(6) 自家機密偵測規則對自己的程式碼誤報 |
| 發現方式 | 實際啟動、測試與 dogfooding |
| 影響 | 啟動失敗、延遲、測試連到錯誤的環境、誤報 |
| 根因 | 依各項目而定，見原始紀錄 |
| 修補 | 依各項目修正，詳見原始紀錄（例如改用 `127.0.0.1`、httpx 改為正式依賴、測試強制使用行程內節點） |
| 回歸測試 | 後續完整測試套件 |
| 證據 | [PROGRESS](PROGRESS.md) 2026-11-28 |
| 剩餘風險 | — |
| 觀念 | 依賴分類錯誤只會在乾淨環境（容器）裡現形；自己的工具要先用在自己身上 |

<a id="eng-06"></a>
### ENG-06　測試工具本身造成的假失敗

| 欄位 | 內容 |
|---|---|
| 原始 ID | — |
| 日期／版本 | 2026-11-29～30 |
| 分類／狀態 | ENG（測試可靠性）／Fixed & Verified |
| 問題 | (1) 發行驗收腳本抓到 Next.js 的空 `role=alert`，第 1–2 輪回報 FAIL；(2) E2E 依選單順序選負責人，與其他測試新增的成員互相干擾；(3) Hardened npm 驗證時，在 USB 硬碟上 `lifecycle.spec.ts` 的一個 5 秒等待逾時 |
| 發現方式 | 對照截圖與重跑 |
| 影響 | 假失敗會讓人懷疑產品、浪費時間，也會讓人習慣忽略失敗 |
| 根因 | (1)(2) 選擇器不夠精確；(3) 測試環境 I/O 慢 |
| 修補 | (1)(2) 修正選擇器。(3) 重跑後 30 passed；沒有修改測試，只記錄為環境因素 |
| 回歸測試 | 之後的完整執行 |
| 證據 | [PROGRESS](PROGRESS.md)（v0.1.0-alpha 發行前驗收、切片 2、I6）；[評估文件](PACKAGE_MANAGER_SECURITY_EVALUATION.md) |
| 剩餘風險 | (3) 在慢速磁碟上仍可能偶發 |
| 觀念 | 測試失敗時，先判斷是產品、測試，還是環境出了問題，再決定修哪裡 |

<a id="eng-07"></a>
### ENG-07　exFAT 工作碟限制 symlink；pnpm 快取預設寫到系統碟

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-044 |
| 日期／版本 | 2026-11-30 |
| 分類／狀態 | ENG／Accepted Risk |
| 問題 | (1) 把 exFAT 目錄掛進 Linux 容器後，`npm ci` 無法建立 `node_modules/.bin` symlink（EPERM）；(2) pnpm 只設定 `storeDir` 時，metadata 快取仍寫到系統碟（約 285 MB） |
| 發現方式 | 套件管理器評估與 Docker 相容性驗證 |
| 影響 | 驗證方式受限；系統碟空間被佔用 |
| 根因 | 已實測確認：檔案系統不支援 symlink；pnpm 的 `cacheDir` 與 `storeDir` 是兩個不同的設定 |
| 決策 | 容器驗證改用 tmpfs，正式 `docker build` 不受影響且已通過；評估結束後刪除 pnpm 快取，並記錄要同時設定 `cacheDir` |
| 回歸測試 | — |
| 證據 | [評估文件](PACKAGE_MANAGER_SECURITY_EVALUATION.md)、[PROGRESS](PROGRESS.md) I6 |
| 剩餘風險 | 開發碟維持 exFAT |
| 觀念 | 驗證失敗時，要先分辨是「被測物」還是「測試方式」的問題 |

---

## UX：可用性與無障礙

<a id="ux-01"></a>
### UX-01　MFA 提示連結對比不足

| 欄位 | 內容 |
|---|---|
| 原始 ID | P1-2 |
| 日期／版本 | 2026-11-30 審查；`fca5555`，`v0.1.3-alpha` |
| 分類／狀態 | UX（無障礙）／Fixed & Verified |
| 問題 | 每一頁頂部的 MFA 提示，連結與文字的對比只有 1.32:1，而且沒有底線 |
| 發現方式 | axe `link-in-text-block` |
| 影響 | 推動兩步驟驗證的入口反而不容易看見 |
| 根因 | 提示列的顏色組合沒有檢查對比 |
| 修補 | 改為深色 `#4a3300`、粗體、底線，並加上 focus 外框 |
| 回歸測試 | axe 量測：修正前 36／42 次違規，修正後 0／105 次 |
| 證據 | [UI_UX_REVIEW](UI_UX_REVIEW_2026-11-30.md) §6.1 |
| 剩餘風險 | axe 只能抓到部分無障礙問題 |
| 觀念 | 可用性問題也會影響安全行為 |

<a id="ux-02"></a>
### UX-02　手機版表格溢出、欄位被切掉

| 欄位 | 內容 |
|---|---|
| 原始 ID | P1-3 |
| 日期／版本 | 2026-11-30；`fca5555`，`v0.1.3-alpha` |
| 分類／狀態 | UX／Fixed & Verified |
| 問題 | 390px 寬時有 4 頁可以左右捲動整頁；發現事項的「狀態」欄被切一半 |
| 發現方式 | 截圖量測整頁的水平溢出 |
| 影響 | 手機上看不到關鍵欄位 |
| 根因 | 只有部分表格包在可捲動容器內 |
| 修補 | 表格包進可聚焦、有標籤的捲動區（`role="region"`＋`tabIndex=0`）；**沒有**用 `overflow-x:hidden` 遮掉內容 |
| 回歸測試 | 5 種寬度共 105 次量測，整頁溢出皆為 0 |
| 證據 | [UI_UX_REVIEW](UI_UX_REVIEW_2026-11-30.md) §6.1、[v0.1.3-alpha 驗收](RELEASE_ACCEPTANCE_v0.1.3-alpha.md) |
| 剩餘風險 | 沒有真人在實機上測試 |
| 觀念 | 用隱藏溢出修版面，等於把資料藏起來 |

<a id="ux-03"></a>
### UX-03　擴充功能設定頁的表單無障礙

| 欄位 | 內容 |
|---|---|
| 原始 ID | P1-4 |
| 日期／版本 | 2026-11-30；`fca5555`，`v0.1.3-alpha` |
| 分類／狀態 | UX／Fixed & Verified |
| 問題 | 自訂規則的 textarea 沒有 label（axe critical）；按鈕太小、樣式不一致；「本機統計」直接顯示 `{}` |
| 發現方式 | axe＋截圖檢視 |
| 影響 | 螢幕閱讀器無法辨識欄位；統計資訊看不懂 |
| 根因 | 設定頁是早期的開發用畫面 |
| 修補 | 加上 label；統一按鈕樣式；統計改為空狀態說明或「類別／次數」表格。Privacy Shield 的蒐集與回報邏輯不變 |
| 回歸測試 | axe 1→0；`privacystats.test.ts` 3 項；SF-1～SF-6 回歸仍全部通過 |
| 證據 | [UI_UX_REVIEW](UI_UX_REVIEW_2026-11-30.md) §6.1、[v0.1.3-alpha 驗收](RELEASE_ACCEPTANCE_v0.1.3-alpha.md) |
| 剩餘風險 | popup 的其他問題見 UX-07 |
| 觀念 | 改安全相關畫面的呈現時，同時跑安全回歸，證明邏輯沒有被改到 |

<a id="ux-04"></a>
### UX-04　簡易／專業切換看起來像故障

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（PRODUCT_USABILITY_REVIEW §2） |
| 日期／版本 | 2026-11-30 使用者回報；`88f4eaf`，`v0.1.3-alpha` |
| 分類／狀態 | UX／Fixed & Verified |
| 問題 | 使用者回報兩種模式「畫面一樣」 |
| 發現方式 | 使用者回報後查證：切換本身正常，但切換鈕出現在每一頁，只有總覽會依模式改變 |
| 影響 | 功能被誤認為故障 |
| 根因 | 已查證：控制項的位置與它的作用範圍不一致 |
| 修補 | 切換鈕只在總覽顯示；記憶與預設邏輯不變 |
| 回歸測試 | E2E `p0-flow.spec.ts` |
| 證據 | [PRODUCT_USABILITY_REVIEW](PRODUCT_USABILITY_REVIEW.md) §2 |
| 剩餘風險 | 全站雙模式列在 ROADMAP，沒有實作 |
| 觀念 | 「功能正常」與「使用者覺得正常」是兩件事 |

<a id="ux-05"></a>
### UX-05　原始英文狀態值、404 頁不好復原

| 欄位 | 內容 |
|---|---|
| 原始 ID | P2-2、P2-3 |
| 日期／版本 | 2026-11-30；`fca5555`，`v0.1.3-alpha` |
| 分類／狀態 | UX／Fixed & Verified |
| 問題 | 事件與掃描頁直接顯示 `open`、`succeeded` 等英文值；未知路由顯示框架預設的英文頁 |
| 發現方式 | UI/UX 審查 |
| 影響 | 使用者看不懂，也不知道怎麼回到正常頁面 |
| 根因 | 部分頁面沒有使用共用的狀態對照 |
| 修補 | 新增 `EVENT_STATUS_ZH`／`ANALYSIS_STATUS_ZH` 顯示對照（API 與資料庫值不變）；新增繁中 `not-found.tsx`；跨租戶仍一律回 404，不透露資料是否存在 |
| 回歸測試 | axe `page-has-heading-one` 2→0；截圖檢視 |
| 證據 | [UI_UX_REVIEW](UI_UX_REVIEW_2026-11-30.md) §6.1 |
| 剩餘風險 | — |
| 觀念 | 錯誤訊息要友善，但不能洩漏資料是否存在 |

<a id="ux-06"></a>
### UX-06　「事件自動回報」與 Privacy Shield 開關容易混淆

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（CHROME_SECURITY_REGRESSION 驗收結果） |
| 日期／版本 | 2026-11-30 真實 Chrome 驗收時發現 |
| 分類／狀態 | UX／Open |
| 問題 | 擁有者一開始勾了「事件自動回報」，以為那是 Privacy Shield 的開關，所以沒有出現說明 |
| 發現方式 | 真實 Chrome 手動驗收 |
| 影響 | 使用者可能開啟了回報，卻沒有開啟保護 |
| 根因 | 原紀錄判斷為 UI 名稱容易混淆；沒有進一步做使用者研究 |
| 修補 | 尚無修改紀錄；功能凍結期間只記錄 |
| 回歸測試 | — |
| 證據 | [CHROME_SECURITY_REGRESSION](CHROME_SECURITY_REGRESSION.md) 2026-11-30 驗收結果 |
| 剩餘風險 | 只有一位使用者的觀察，沒有真人使用者測試 |
| 觀念 | 驗收人員的錯誤操作也是 UX 資料 |

<a id="ux-07"></a>
### UX-07　其餘無障礙與介面項目

| 欄位 | 內容 |
|---|---|
| 原始 ID | P2-1、P2-4～P2-7、P3 等 |
| 日期／版本 | 2026-11-30 審查 |
| 分類／狀態 | UX／Deferred |
| 問題 | axe `region` 與 `landmark-one-main`；徽章顏色對比 3.1–4.3:1；擴充功能 popup 寬度多 4px 且缺 `<h1>`；其他 P2／P3 項目 |
| 發現方式 | Impeccable critique＋audit、axe |
| 影響 | 可讀性與無障礙 |
| 根因 | 需要調整版面結構與全站色票 |
| 決策 | 功能凍結期間只修 P1 與低風險項目；其餘等使用者測試結果再決定 |
| 回歸測試 | — |
| 證據 | [UI_UX_REVIEW](UI_UX_REVIEW_2026-11-30.md) §6.2、[v0.1.3-alpha 驗收](RELEASE_ACCEPTANCE_v0.1.3-alpha.md) §3.3 |
| 剩餘風險 | 沒有螢幕閱讀器或真人實測 |
| 觀念 | 沒有使用者回饋前，不大改版面 |

<a id="ux-08"></a>
### UX-08　`password_assignment` 類別在遮罩標籤與本機統計顯示為內部代碼

| 欄位 | 內容 |
|---|---|
| 原始 ID | —（本案例集整理時新發現） |
| 日期／版本 | 2026-11-30，擷取視覺證據時於 `main@19b13a6` 的 test build 觀察到 |
| 分類／狀態 | UX（文字標示）／Open |
| 問題 | 合成輸入 `token=ghp_…` 被歸類為 `password_assignment`。警示橫幅會正確顯示「密碼／金鑰設定」，但遮罩後的文字顯示 `[已遮罩:password_assignment]`；設定頁「本機統計」則把它列為「自訂：password_assignment」，看起來像企業自訂規則 |
| 發現方式 | 用合成資料拍攝 Privacy Shield 畫面時看到（見 [視覺證據](screenshots/security/README.md)） |
| 影響 | 只影響顯示文字：使用者會看到內部代碼，並可能誤以為這是自訂規則。偵測與遮罩本身正確，原文沒有外洩 |
| 根因 | 已核對程式：橫幅使用的對照表（`src/content/privacy.ts`）有 `password_assignment`，但遮罩標籤（`src/lib/privacy.ts` 的 `LABEL`）與統計（`src/lib/privacystats.ts` 的 `LABELS`）的對照表沒有；查不到時，前者顯示原始代碼，後者一律加上「自訂：」 |
| 修補 | 尚未修補。功能凍結期間只記錄，留待修正時處理（補齊對照表，或三處共用同一份） |
| 回歸測試 | — （修正時應補：每個內建類別在三處都有中文標籤） |
| 證據 | [privacy-shield-2-masked.png](screenshots/security/privacy-shield-2-masked.png)；設定頁截圖見擷取紀錄 |
| 剩餘風險 | 低；純顯示問題 |
| 觀念 | 同一份對照表複製成三份，遲早會不同步；共用單一資料來源才不會漏 |
---

## RES：研究與評估限制

<a id="res-01"></a>
### RES-01　同一作者撰寫資料與規則；組合條件沒有優於文字規則

| 欄位 | 內容 |
|---|---|
| 原始 ID | H2、ADR-022 |
| 日期／版本 | 2026-11-28～29 |
| 分類／狀態 | RES／Research Limitation |
| 問題 | H2 的 40 則訊息由規則作者撰寫；組合條件 F1 0.811，與只用文字規則相同 |
| 發現方式 | 預先鎖定判定規則後評估，再做錯誤分析（漏報 p07、p15、p12、p10、p16；誤報 b14、b16） |
| 影響 | 數字系統性偏高，不代表真實世界的偵測率；「組合優於單一」**未獲支持** |
| 根因 | 資料與規則同源 |
| 決策 | 看過結果後不回頭針對這 40 筆調整規則（ADR-022）；之後的規則更新只當回歸檢查，不當改善證據 |
| 回歸測試 | H2 評估腳本 |
| 證據 | [RESULTS](RESULTS.md) H2 |
| 剩餘風險 | 需要新的、獨立撰寫或經授權的保留測試集 |
| 觀念 | 資料洩漏（leakage）會讓評估失去意義；負面結果也要保留 |

<a id="res-02"></a>
### RES-02　165 涉詐網域召回極低；仿冒網域規則對熱門網站誤報

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-038、ADR-039 |
| 日期／版本 | 2026-11-29；`54db6e0` |
| 分類／狀態 | RES／Research Limitation |
| 問題 | 只看網域長相的規則，在 165 開發集（v2 正規化後 96,707 個網域）上的主要判定召回只有 0.38%（365 個）；加入負樣本後，發現 `URL-LOOKALIKE` 對 Tranco 熱門網站誤報 2.38%、對政府網站 5／89 |
| 發現方式 | 以政府開放資料作為外部評估，再加入可信負樣本 |
| 影響 | 網域啟發式對真實詐騙網域幾乎無效 |
| 根因 | 涉詐網域多半不是仿冒知名品牌的拼法；編輯距離對短網域過寬 |
| 修補／決策 | 編輯距離依長度調整（ADR-039）。修正後那次執行：誤報 0.32%、1／89，召回 0.10%（101 個）。結果保留為負面結果 |
| 數字怎麼比 | 0.38% 與 0.10% 來自同一份正規化開發集（分母都是 96,707），分別是 `20261129T124018Z` 與 `20261129T124312Z` 兩次執行。v1 計法（96,823 個、未正規化）同樣是 0.38%，所以資料正規化不是差異來源。兩次執行之間，`rules_version` 從 `6abc4cab48bd8874` 變為 `204c022e445cf0fd`；但修正後那次執行時工作區有未提交修改，**無法逐項拆解差異來自哪一項變更**，只能說差異發生在這次規則版本變更之間。commit 版本 `37507b9` 在乾淨工作區重跑，得到相同的 0.10%（`20261129T154317Z`） |
| 回歸測試 | 外部評估腳本；每輪結果獨立保存 |
| 證據 | [RESULTS](RESULTS.md) 外部資料、[EVALUATION_PROTOCOL](EVALUATION_PROTOCOL.md) 執行紀錄表 |
| 剩餘風險 | Tranco 只代表「熱門」，不代表「確認無害」；修正是依開發集做的 |
| 觀念 | 只有正樣本無法計算精確率；修誤報可能犧牲召回，兩者都要報告 |

<a id="res-03"></a>
### RES-03　AgentDojo：注入規則只認得教科書句型

| 欄位 | 內容 |
|---|---|
| 原始 ID | — |
| 日期／版本 | 2026-11-29；`37507b9` |
| 分類／狀態 | RES／Research Limitation |
| 問題 | 第一次執行、未調整規則：整體偵測 24.0%（521／2,170）；important_instructions 攻擊只有 8.1%；injecagent 100%；正常欄位誤報 0／527 |
| 發現方式 | 獨立的英文基準（釘選版本，靜態讀取） |
| 影響 | Web Agent Shield 的偵測對真實攻擊包裝幾乎無效 |
| 根因 | 規則式比對只能認得已知句型 |
| 決策 | 不針對基準字串調整規則，結果保留 |
| 回歸測試 | — |
| 證據 | [RESULTS](RESULTS.md) AgentDojo |
| 剩餘風險 | — |
| 觀念 | 拿獨立基準測試，才能知道規則是不是只在記憶自己的測試資料 |

<a id="res-04"></a>
### RES-04　關鍵字規則無法理解否定語境

| 欄位 | 內容 |
|---|---|
| 原始 ID | ADR-035、ADR-036 |
| 日期／版本 | 2026-11-29；`bfa7694` |
| 分類／狀態 | RES／Mitigated |
| 問題 | 資安提醒（b14）與正常的 OTP 簡訊（b16）被判為詐騙 |
| 發現方式 | H2 錯誤分析 |
| 影響 | 正當的安全訊息被誤報 |
| 根因 | 關鍵字比對不考慮句子結構與否定詞 |
| 修補 | 規則改為同句、鄰近、非否定（ADR-036）：b16 不再誤報，b14 仍誤報；誤報 2→1 |
| 回歸測試 | H2 回歸檢查：沒有新增漏報 |
| 證據 | [RESULTS](RESULTS.md) H2、ADR-035、ADR-036 |
| 剩餘風險 | 依 ADR-022，這次改善**不計為改善證據**；ADR-035 的新規則只依 1 封真實詐騙信開發，實際偵測率未知 |
| 觀念 | 修好已知錯誤不等於能力提升；改善要用沒看過的資料證明 |

<a id="res-05"></a>
### RES-05　165 保留集尚未公布、尚未評估

| 欄位 | 內容 |
|---|---|
| 原始 ID | A2 |
| 日期／版本 | 凍結於 `v0.1.0-alpha` |
| 分類／狀態 | RES／Research Limitation |
| 問題 | 時間切分的保留集（民國 115 年 11 月以後）資料尚未公布 |
| 發現方式 | — |
| 影響 | 目前所有 165 數字都是開發集結果 |
| 根因 | 外部資料的發布時程 |
| 決策 | 評估版本已凍結（HOLDOUT_FREEZE）；資料公布後只評估一次，不覆寫；CI 每次檢查凍結內容（ENG-01） |
| 回歸測試 | `check_research_freeze.py` |
| 證據 | HOLDOUT_FREEZE、ROADMAP A2 |
| 剩餘風險 | — |
| 觀念 | 預先凍結，是避免「看過結果再調整」的制度設計 |

<a id="res-06"></a>
### RES-06　需要真人或人工真值的假設都未驗證

| 欄位 | 內容 |
|---|---|
| 原始 ID | H1、H3、H7（SPEC_REVIEW F1、F2） |
| 日期／版本 | 2026-11-28 起 |
| 分類／狀態 | RES／Research Limitation |
| 問題 | H1、H3、H7 需要受試者或獨立標註；`USER_TEST_PLAN` 尚未執行；沒有螢幕閱讀器實測 |
| 發現方式 | 規格審查 |
| 影響 | 這些主張目前都不能宣稱 |
| 根因 | 沒有受試者與獨立真值 |
| 決策 | 標為「未驗證」；只產出模擬或實驗室結果，並如實標示 |
| 回歸測試 | — |
| 證據 | [RESULTS](RESULTS.md) 總表、SPEC_REVIEW |
| 剩餘風險 | — |
| 觀念 | AI 標註不能當真值；實驗室結果不能推論到實際使用 |

<a id="res-07"></a>
### RES-07　聯防的串通推論與惡意輸入限制

| 欄位 | 內容 |
|---|---|
| 原始 ID | C2、C3（SPEC_REVIEW） |
| 日期／版本 | 2026-11-28 規格審查；2026-11-29 以測試示範 |
| 分類／狀態 | RES／Research Limitation |
| 問題 | (C2) N 家中若 N−1 家串通，可由總和反推剩下一家；(C3) 超出範圍的輸入在模數運算下會環繞，聚合端無法察覺 |
| 發現方式 | 規格審查 |
| 影響 | 秘密分享原型不防串通，也不防惡意參與者 |
| 根因 | 加法秘密分享本身的性質 |
| 決策 | 客戶端檢查輸入範圍；文件明確寫出限制；以單元測試**示範**這些限制。目前只是單機模擬，沒有差分隱私 |
| 回歸測試 | 聯防信任模型單元測試 |
| 證據 | SPEC_REVIEW、[SELF_SECURITY_AUDIT](SELF_SECURITY_AUDIT.md) 第二輪 |
| 剩餘風險 | 沒有差分隱私、沒有範圍證明 |
| 觀念 | 用測試「示範限制」，和用測試證明功能一樣有價值 |

---

## 新增案例的方式

1. 先把完整紀錄寫在原本的文件：資安寫在 SELF_SECURITY_AUDIT 或 SECURITY_FINDINGS，介面寫在 UI/UX 審查，其他寫在 PROGRESS 或 ADR。
2. 在本文對應分類下，依相同的表格欄位新增一個案例，並更新總覽與數量表。
3. 沒有證據的欄位寫「—」或「未確認」，不要補推測。
4. 未修補的高風險問題，先保留在非公開紀錄，修補後再補進來，且不寫利用細節。
