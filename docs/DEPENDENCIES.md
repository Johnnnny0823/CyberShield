# 依賴版本與授權（DEPENDENCIES）

> 2026-11-28 量測。版本以 `backend/uv.lock`、`frontend/package-lock.json` 為準。Python 套件授權取自套件中繼資料（`importlib.metadata`）；其餘標「官方來源」者為專案公開授權，正式散布前請再以官方來源核對。

## 後端（Python 3.12）

| 套件 | 版本 | 授權 | 用途 |
|---|---|---|---|
| fastapi | 0.165.0 | MIT | API |
| uvicorn | 0.54.0 | BSD-3-Clause | ASGI server |
| sqlalchemy | 2.1.9 | MIT | ORM |
| psycopg (binary) | 3.3.9 | LGPL-3.0-only | PostgreSQL driver（動態連結使用） |
| alembic | 1.20.1 | MIT | migration |
| pydantic / pydantic-settings | 2.14.4 / 2.16.3 | MIT | 驗證、設定 |
| argon2-cffi | 25.1.0 | MIT | 密碼雜湊 |
| idna | 3.20 | BSD-3-Clause | IDN 解碼 |
| tldextract | 5.4.0 | BSD-3-Clause | Public Suffix（離線快照） |
| python-multipart | 0.0.34 | Apache-2.0 | 上傳 |
| pyyaml | 6.0.4 | MIT | Skill frontmatter（`safe_load`） |
| httpx | 0.29.0 | BSD-3-Clause | 聯防節點 HTTP client、測試 |
| pytest / ruff（dev） | 9.2.0 / 0.17.6 | MIT | 測試、lint |

## 前端

| 套件 | 版本 | 授權（官方來源） |
|---|---|---|
| next | 16.4.6 | MIT |
| react / react-dom | 19.3.0 | MIT |
| @playwright/test（dev） | 1.65.1 | Apache-2.0 |
| typescript（dev） | 5.9.3 | Apache-2.0 |
| eslint（dev） | 9.39.5 | MIT |

## 掃描工具（只在 worker 映像內，固定版本）

| 工具 | 版本 | 來源 | 授權（官方來源） | 備註 |
|---|---|---|---|---|
| Gitleaks | v8.30.1 | `zricethezav/gitleaks:v8.30.1` 複製二進位 | MIT | |
| OSV-Scanner | v2.7.1 | `ghcr.io/google/osv-scanner:v2.7.1` | Apache-2.0 | 需離線 DB，否則 unavailable |
| Trivy | 0.76.2 | `aquasec/trivy:0.76.2` | Apache-2.0 | 需離線 DB，否則 unavailable |
| Semgrep CE | 1.187.0 | PyPI | LGPL-2.1（引擎） | 只用本專案自有規則 `semgrep_rules/`；未使用 Registry 規則 |

## 基礎映像

`python:3.12-slim`、`node:22-alpine`、`postgres:17-alpine`。
