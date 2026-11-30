# Package Manager 供應鏈安全評估（2026-11-30）

> 決策：**保留 npm 10.9，強化安裝政策；pnpm 延後**（ADR-044）。本文是評估摘要，原始量測在 repo 之外的工作區保存。
> 本文**不**主張 npm 比 pnpm 安全，也**不**主張供應鏈風險已消除。

## 1. 範圍與現況

| 環境 | Node | npm |
|---|---|---|
| 開發機（Windows，工作區在 exFAT 外接碟） | 22.12.0 | 10.9.0 |
| Docker `node:22-alpine` | 22.23.5 | 10.9.9 |
| GitHub Actions（setup-node 22） | 22.23.5 | 10.9.9 |

- 兩份 `package-lock.json`（lockfileVersion 3）：
  - frontend：10 個直接依賴，396 個 name@version。
  - extension：6 個直接依賴，117 個套件。
  - 全部來自 `registry.npmjs.org`，全部有 sha512 integrity。
- 有安裝腳本的依賴：只有 extension 的 `esbuild@0.28.2`（dev）與 `fsevents@2.3.3`（optional，僅 macOS）。frontend 為 0。
- 兩個專案都沒有 `pre*`／`post*` 腳本，所以 `ignore-scripts` 不影響 `npm run build`／`npm test`。

## 2. 三種方案的安全機制

「實測」是指在隔離工作區，以本機無害的合成套件與良性 registry 套件 `ms` 驗證。測試全程未下載或執行任何真實惡意套件。

| 機制 | npm（預設） | Hardened npm 10.9（本次採用） | Hardened pnpm 12.23（hoisted） |
|---|---|---|---|
| 依賴安裝腳本 | 預設執行（實測） | `.npmrc` 的 `ignore-scripts=true` 全部阻擋（實測）。**沒有逐套件允許清單**：`allowScripts` 欄位 10.9 不認得，實測仍會執行。需要時以 `npm rebuild <pkg> --ignore-scripts=false` 顯式放行（實測） | 預設阻擋，且安裝以 `ERR_PNPM_IGNORED_BUILDS` 失敗，迫使逐一審查（實測）。可用 `allowBuilds` 逐套件允許或拒絕（實測） |
| 最小發布期（cooldown） | 無 | **無**：`--min-release-age` 在 10.9 被靜默忽略（實測）。只有 `--before=<日期>`，屬絕對日期，不適合日常使用 | `minimumReleaseAge`（文件預設 1440 分）。設定值實測有效；以 `minimumReleaseAgeExclude: [pkg@x.y.z]` 精確版本例外實測有效 |
| tarball integrity | 有 | 有（竄改 lockfile → `EINTEGRITY`，實測） | 有（實測失敗） |
| Registry 簽章／provenance | `npm audit signatures`（手動） | CI 對兩個專案都以阻擋方式執行 `npm audit signatures`（§4） | `pnpm audit signatures`（實測可用） |
| 信任降級防護 | 無 | 無 | `trustPolicy: no-downgrade`。**只驗證到設定被接受；真正的降級情境未實測**，因為無法在本機無害地偽造 provenance 降級 |
| lockfile 一致性 | `npm ci` 不一致即失敗 | 同左 | `--frozen-lockfile` |
| 遞移依賴隔離 | 無（扁平） | 無 | **hoisted 模式也無**。isolated 模式才有，但在 exFAT 無法使用 |
| exotic 子依賴（URL／git） | 允許（實測） | 允許：`--allow-remote` 10.9 不認得（實測） | 預設阻擋（`ERR_PNPM_EXOTIC_SUBDEP`，實測） |
| 漏洞稽核 | `npm audit` | 保留 CI 既有 `npm audit --audit-level=high` | `pnpm audit` |

**pnpm 的額外優勢（真實存在，本次未採用）：**
- 安裝時強制 cooldown。
- 預設阻擋 exotic 子依賴。
- 新增帶腳本的依賴時，安裝直接失敗。
- 可設定信任降級防護。

這些主要保護「未來的依賴更新」。就目前的依賴樹而言，唯一實際存在的安裝時執行面是 esbuild 的安裝腳本，`ignore-scripts=true` 已足以封住。

**npm 10.9 的已知限制：**
- 沒有逐套件允許清單。
- 沒有 cooldown。
- 不阻擋 exotic 子依賴。
- 沒有信任降級防護。
- 不支援的參數會被**靜默忽略**。所以本次只使用 10.9 確實支援的 `ignore-scripts`，並在 CI 與 Dockerfile 用 `npm config get ignore-scripts` 斷言它生效。

**限制安裝腳本不能阻止執行階段的惡意程式碼。** 被入侵的套件仍可能在 `import`、建置、測試或正式執行時執行惡意程式碼。

**通過 registry 簽章與 provenance 檢查，只證明套件由該 registry 或該 CI 流程發布，不證明內容安全。** 維護者帳號被盜後發布的版本，一樣會有有效簽章。`npm audit` 沒有發現問題，也不代表沒有惡意套件。

## 3. 相容性證據（隔離 worktree，exFAT）

| 驗收 | npm `ci --ignore-scripts` | pnpm hoisted（esbuild 腳本拒絕） |
|---|---|---|
| extension tsc／Vitest／build | ✅／96 passed／✅ | ✅／96 passed／✅ |
| extension Chromium E2E（含 SF-1～SF-6 的 `security.spec`） | ✅ 30 passed（見註） | ✅ 30 passed |
| frontend tsc／eslint／`next build` | ✅／✅／✅ | ✅／✅／✅ |
| frontend Playwright E2E | ✅ 19 passed | ✅ 19 passed |
| exFAT | ✅ | ⚠️ 只能 hoisted：isolated 需要 symlink，在 exFAT 失敗 |

- 註：npm 那次第一次跑時，`lifecycle.spec.ts` 中一個 5 秒等待在 USB 硬碟上逾時。同檔其餘 serial 測試因此未執行。重跑 30 passed，與安裝腳本無關。
- **esbuild 安裝腳本審查**：
  - Windows：只做版本驗證。
  - Linux／macOS：做 binary 的 hardlink 最佳化。
  - 平台套件缺失時：先嘗試 `npm install`，再退回直接下載，並以 `package.json` 內嵌的 SHA-256 驗證。
  - 停用腳本後，`bin/esbuild` 會保持 JS wrapper，經 `@esbuild/<platform>` optional 依賴的 binary 正常運作。上表 build、Vitest、E2E 全部通過即為證明。
- 以 `pnpm import` 轉換 lockfile 後，name@version 集合與原本完全相同（396＝396、117＝117）。

## 4. `npm audit signatures` 納入 CI

兩個 job 都是**阻擋**步驟。簽章驗證失敗時預設不合併，不使用全面性的 `continue-on-error`（fail-open）。

| 環境 | frontend | extension |
|---|---|---|
| 開發機（npm 10.9.0，Windows） | 349 個 verified registry signatures、83 個 verified attestations | **`FETCH_ERROR`**：registry 對 `esbuild@0.28.2` 公布了 provenance，但從開發機的網路取得該 attestation URL 時，固定回傳 HTTP 200 `text/plain "OK"`，npm 10.9 中止整個驗證。多次重試結果相同，2026-11-30 22:51 仍是如此 |
| GitHub Actions（run 46442485786，ubuntu-24.04，npm 10.9.9） | 354 個 verified registry signatures、88 個 verified attestations | **成功**：48 個 verified registry signatures、25 個 verified attestations |

- 開發機上，相鄰的 `esbuild@0.28.1`，以及 `@esbuild/win32-x64`、`@esbuild/linux-x64` 的 `0.28.2` 都正常。
- 同一個端點在 CI 成功、在開發機失敗，代表問題與網路路徑或環境有關，**不能視為 registry 已永久修正**。
- **失敗處理政策：**
  - CI 的簽章驗證失敗時，保留日誌、停止合併、調查原因。
  - 不得自動恢復 `continue-on-error`，也不以升級或移除套件繞過。
  - `invalid` 或 `missing` 簽章一律視為阻擋。
- 開發機不要求執行此步驟。
- 這一步**不是惡意套件偵測**（見 §2）。

## 5. 效能與磁碟（單次量測，USB HDD exFAT，±30% 視為雜訊）

| 專案 | 工具 | 冷快取 | 暖快取 | 冷−暖（≈ 下載） |
|---|---|---|---|---|
| frontend | npm 10.9 ci | 511 s | 454 s（另一次 433 s） | ≈ 57 s |
| frontend | pnpm hoisted | 411 s | 561 s（含 17,199 檔 integrity 驗證 44 s） | 不可分解 |
| extension | npm 10.9 ci | 67 s | 32 s（另一次 75 s） | ≈ 34 s |
| extension | pnpm hoisted | 50 s | 21 s | ≈ 29 s |

- 時間組成：下載約占 10%。主要成本是在 exFAT 上解壓與建立約 21,500 個檔案。exFAT 的叢集為 256 KB，所以 428 MB 邏輯大小會占用 6.1 GB 磁碟。
- pnpm 在 hoisted 模式使用複製，沒有 hardlink 優勢。
- CI（Linux）的速度差異未量測。

| frontend 磁碟（邏輯／exFAT 實際占用） | npm | pnpm hoisted |
|---|---|---|
| 快取／Store | 110 MB / 541 MB | 420 MB / 4,928 MB |
| node_modules | 428 MB / 6,171 MB | 418 MB / 6,157 MB |
| 合計 | 6.7 GB | 11.1 GB |

pnpm 若只設定 `storeDir`、未設定 `cacheDir`，metadata 快取會寫到系統碟的 `%LOCALAPPDATA%\pnpm-cache`（本次約 285 MB，已清除）。

## 6. 加權評分（主觀判斷值，不是量測值）

| 項目（權重） | npm | Hardened npm | Hardened pnpm hoisted |
|---|---|---|---|
| 供應鏈安全（40%） | 2 | 3.5 | 4.5 |
| 相容性與穩定（25%） | 5 | 5 | 4 |
| 長期維護（15%） | 5 | 5 | 3 |
| 安裝與建置速度（15%） | 3 | 3 | 3.5 |
| 磁碟（5%） | 5 | 5 | 3 |
| **加權** | **3.50** | **4.10** | **3.93** |

**敏感度分析：** 若安全分改為 npm 3、pnpm 5，結果變成 pnpm 4.13 對 Hardened npm 3.90。換句話說，若更重視安裝時強制的 cooldown 與 exotic 阻擋，pnpm 同樣站得住。本次選擇 npm 的原因是：
- 差距小；
- 目前的依賴樹已由 `ignore-scripts` 涵蓋；
- 遷移到 pnpm 需要改動 7 個檔案中的 41 處 npm 引用、新增兩份 lockfile 與設定，且在 exFAT 上只能使用 hoisted。

## 7. exFAT 與 hoisted 的取捨

- exFAT 不支援 symlink、junction 與 hardlink，所以 pnpm 預設的 isolated linker 無法安裝。
- hoisted 模式可以安裝，且 pnpm 的安裝政策全部仍然生效：腳本阻擋、allowBuilds、exotic 阻擋、release age 與精確例外、integrity、audit signatures、trustPolicy 設定都已實測。
- 但 hoisted 模式失去遞移依賴隔離，phantom dependency 仍可能發生，這點與 npm 相同。
- pnpm 的 store 以逐檔方式存放，在 256 KB 叢集上占用明顯放大。

## 8. Cooldown 與緊急例外

npm 10.9 沒有工具層的 cooldown，所以改用流程規則：

- 依賴升級 PR 預設只採用發布滿 7 天的版本，以 `npm view <pkg> time --json` 查證。
- 例外必須同時符合以下條件：
  1. 引用 GHSA 或 CVE 編號；
  2. 只釘到精確版本；
  3. 由專案擁有者在 PR 中明確核准；
  4. 記錄於 PR 描述或 ADR。

若日後採用 pnpm：

- 設定 `minimumReleaseAge: 10080`。
- 例外只允許 `minimumReleaseAgeExclude: [pkg@x.y.z]`，不使用名稱或 pattern。
- 版本發布滿 7 天後，在下一個依賴 PR 中移除該例外。

核准只能來自擁有者，不能來自 bot 或 advisory 內容本身。

## 9. 重新評估條件

1. 依賴數量明顯增加，或引入 git／URL 依賴，需要安裝時強制的 cooldown 或 exotic 阻擋。
2. 開發環境離開 exFAT，pnpm 可以使用 isolated 模式，取得遞移依賴隔離。
3. 評估新版 npm（本次依範圍不納入）：
   - npm 11 起有 `min-release-age`；
   - npm 12 預設阻擋依賴安裝腳本，並把 `allow-git`／`allow-remote` 預設為 `none`，但需要 Node ^22.22.2。CI 與 Docker 的 22.23.5 符合，開發機的 22.12.0 不符合。
   - 可能以「升級 npm」取得大部分額外防護，不必更換 package manager。
4. 若 CI 的 `npm audit signatures` 再出現 provenance 錯誤，先依 §4 停止合併並調查，再決定處理方式。
