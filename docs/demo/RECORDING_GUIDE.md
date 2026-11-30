# Demo 影片錄製與重現說明

> 影片：`cybershield-demo.mp4`（v0.1.3-alpha），完整檔案放在 GitHub Release，不提交進 Git。
> 分鏡依據：[DEMO_VIDEO_SCRIPT.md](../DEMO_VIDEO_SCRIPT.md)。

## 1. 錄製方式

| 項目 | 做法 |
|---|---|
| 系統 | 本機正式 Docker 堆疊（`127.0.0.1:3000` 前端、`127.0.0.1:8000` API）。畫面都是真實系統的即時畫面，沒有 AI 生成或模擬的系統畫面 |
| 擴充功能 | `extension/dist` 正式版（`npm run build`），以未封裝方式載入 Playwright 的 Chromium。腳本會檢查 manifest，測試版（`dist-test`）會被拒絕 |
| 擷取 | Chrome DevTools 螢幕串流（`Page.startScreencast`），JPEG 品質 92。檢視區 1600×800、縮放 1.2 倍，輸出 1920×960 |
| 疊加標示 | 畫面上的滑鼠游標、點擊波紋、橘色框選與標籤，都是錄影腳本為了觀看而加的，不是產品介面 |
| 剪輯 | FFmpeg（libx264、libass）。架構圖用 `docs/diagrams/png/` 的 3840×2160 圖慢速放大；字幕燒進畫面下方 120px 的字幕列，另附 `subtitles.srt` |
| 旁白 | 無，字幕版。Windows 內建語音的合成音訊能否公開散布，授權沒有明確說明；本片不使用付費或來源不明的語音與音樂。音軌為靜音 |
| 帳號 | `owner@demo-a.test`（合成示範企業 A）。密碼在錄影前、鏡頭外輸入，腳本從 `.env` 讀取，不會出現在畫面或紀錄中 |

## 2. 錄影時寫入開發資料庫的資料

全部在合成的「示範企業 A」中，並記入稽核紀錄：

- 1 次訊息／URL 分析（專案自寫的合成釣魚訊息，`.example` 網域不會解析）。
- 1 筆改善任務，其中 1 個步驟被勾選。
- 1 輪模擬聯防統計（三家合成企業）。
- 1 組裝置權杖「影片錄製用（可撤銷）」，供擴充功能同步 165 情資；錄完立即撤銷。

擴充功能使用拋棄式設定檔（`<WORK>/ext-profile`）。自動封鎖在錄影中啟用一次，錄完關閉。研究保留集、fixtures 與凍結規則都沒有讀寫。

## 3. 本片沒有錄製的功能

以下畫面需要使用者點擊擴充功能圖示或授權網站權限，自動化工具無法忠實重現。影片中以說明卡標示，不以模擬畫面代替：

- AI Privacy Shield 在 AI 網站（例如 chatgpt.com）輸入金鑰或個資時的即時提醒與遮罩。
- ScamLens「分析此頁」（需要 `activeTab`，只能由使用者點擊工具列圖示授權）。
- 裝置綁定後的 Privacy Shield 事件回報。

若要補錄，請在真實 Chrome 中手動操作：

1. 依 [RELEASE_ACCEPTANCE_v0.1.3-alpha.md](../RELEASE_ACCEPTANCE_v0.1.3-alpha.md) §2.3、§2.5 操作。
2. 用 Windows「剪取工具」錄影（1920×1080）。
3. 只使用合成資料，例如 `A123456789`，不要按送出。
4. 錄好的檔案交給維護者剪入影片。

## 4. 重現步驟

需要：

- Docker 堆疊已啟動並執行過 `seed-demo`。
- `extension/node_modules`、`frontend/node_modules`（Playwright）已安裝。
- 一個含 libx264 與 libass 的 ffmpeg。

先建置正式版擴充功能：

```powershell
cd D:\CyberSC\extension; npm run build
```

錄製全部分鏡：

```powershell
cd D:\CyberSC; node docs/demo/tools/record.mjs
```

剪輯並輸出影片：

```powershell
$env:CS_FFMPEG = "D:\cs-scratch\demo\tools\ffmpeg.exe"; node docs/demo/tools/build.mjs
```

- 輸出目錄預設為 `D:/cs-scratch/demo/work`（可用 `CS_DEMO_WORK` 更改），不在 repo 內。
- `record.mjs s4 s5` 只重錄指定分鏡；`s5` 需要同一次執行中的 `s3` 或 `s4`。
- `build.mjs` 會輸出：
  - 高畫質母片 `cybershield-demo-master.mp4`（CRF 12）；
  - 發布檔 `cybershield-demo.mp4`（CRF 20，H.264 High、1920×1080、30 FPS）；
  - `docs/demo/` 下的封面、GIF 預覽與字幕。

## 5. 發布

- 完整 MP4 以 GitHub Release Asset 發布在 `v0.1.3-alpha`（不移動 tag）：
  ```powershell
  gh release upload v0.1.3-alpha D:\cs-scratch\demo\work\out\cybershield-demo.mp4
  ```
- `docs/demo/` 只提交封面、GIF、字幕、本說明與腳本。`*.mp4` 已列入 `.gitignore`。
