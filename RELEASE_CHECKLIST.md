# 發布檢查清單（RELEASE_CHECKLIST）

> 適用於 Research Prototype 版本（目前 **v0.1.0-alpha**）。每一項都要**實際執行**並把結果寫進 `docs/PROGRESS.md`；沒做的項目標「未做」，不要勾選。
> 本機注意：git 需加 `-c safe.directory=D:/CyberSC`；**後端 pytest 與前端 Playwright 不要同時跑**（共用 PostgreSQL 容器）。

## 1. 工作區

- [ ] `git -c safe.directory=D:/CyberSC status --short` 沒有輸出（乾淨工作區）。
- [ ] 確認 `.env` 沒有被追蹤：`git -c safe.directory=D:/CyberSC ls-files .env` 沒有輸出。

## 2. 回歸測試（依序執行，記錄指令、通過數與失敗輸出）

| # | 指令 | v0.1.0-alpha 結果 |
|---|---|---|
| 2.1 | `cd backend; uv run pytest`（注意：pyproject 已有 `-q`，再加 `-q` 會連總結行都不印） | 見 PROGRESS |
| 2.2 | `cd backend; uv run ruff check .; uv run ruff format --check .` | 見 PROGRESS |
| 2.3 | `cd frontend; npx tsc --noEmit; npx eslint src e2e` | 見 PROGRESS |
| 2.4 | `cd frontend; npx playwright test`（獨立模式：自建 `cybershield_e2e` 資料庫與 API／worker，約 3–4 分鐘） | 見 PROGRESS |
| 2.5 | `cd extension; npx tsc --noEmit; npx vitest run` | 見 PROGRESS |
| 2.6 | `cd extension; npm run test:e2e`（建置測試版後以真實 Chromium 載入） | 見 PROGRESS |
| 2.7 | `docker compose up -d --build`；`docker compose exec api alembic current` 應為 `0012 (head)` | 見 PROGRESS |
| 2.8 | `cd backend; uv run python scripts/smoke_stack.py`（需 `CS_DEMO_PASSWORD` 與 `.env` 相同） | 見 PROGRESS |

- [ ] 2.5 會改寫 `docs/results/h8_extension_latency.json`；不更新 H8 數字時，跑完要 `git checkout -- docs/results/h8_extension_latency.json`。
- [ ] 跑完後再看一次 `git status`：測試不應留下其他變更。

## 3. 誠實性檢查（每次發布都要做）

- [ ] 沒有捏造任何數字：README、RESULTS、PROGRESS、CHANGELOG 的測試數與實驗數字都能對到實際輸出或 `docs/results/` 檔案。
- [ ] 負面結果仍保留：165 開發集 0.38%→0.10%、AgentDojo 24.0%／8.1%／0 of 527、H2 組合未優於文字規則。
- [ ] 沒有為了數字針對測試答案調規則；任何規則修改都附開發集與負樣本的誤報變化（EVALUATION_PROTOCOL §3.6）。
- [ ] 保留集：資料公布前**未執行**；`holdout_spent_through` 仍為 `null`（或與最近一次真實評估一致）；凍結紀錄 `docs/HOLDOUT_FREEZE.md` 與 registry `holdout_freeze` 的 `rules_version` 相同。
- [ ] 沒有用 AI 模擬使用者冒充真人測試；`USER_TEST_PLAN.md` 仍標「未實測」，除非真的做了。
- [ ] 「未測」清單是最新的（README 未完成清單 11、BROWSER_EXTENSION §3 情境表）。

## 4. 文件一致性

- [ ] README「功能狀態」「測試」「已知限制」「未完成清單」與 `docs/ARCHITECTURE.md`、`docs/RESULTS.md`、`docs/BROWSER_EXTENSION.md` 沒有互相矛盾。
- [ ] 擴充功能的描述區分 (a) 手動、使用者觸發的 DOM 分析與 (b) 選用的已知涉詐網域自動封鎖；用 `git -c safe.directory=D:/CyberSC grep -n -E "只在使用者按下|只有手動|主動模式|直接封鎖" -- README.md docs` 檢查，每一處都要能分清 (a)、(b)。
- [ ] migration 數量與 `backend/alembic/versions/` 一致（目前 0001–0012）。
- [ ] `CHANGELOG.md` 有本版條目。

## 5. 展示環境

- [ ] 依 `docs/DEMO.md` 從頭走一次，每一步記錄結果（含截圖時要檢查畫面：zh-TW 標籤、表格不擠壓）。

## 6. 標記與推送

- [ ] `git -c safe.directory=D:/CyberSC tag -a v0.1.0-alpha -m "Research Prototype v0.1.0-alpha"`（只在上面全部完成後）。
- [ ] `git -c safe.directory=D:/CyberSC push origin main`；`git -c safe.directory=D:/CyberSC push origin v0.1.0-alpha`。
- [ ] 在 PROGRESS 記下最後的 commit hash。
