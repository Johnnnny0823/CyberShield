"""Smoke test against a running docker compose stack (API on 127.0.0.1:8000).

  CS_DEMO_PASSWORD=... uv run python scripts/smoke_stack.py

Logs in as the seeded demo owner, registers + authorizes a synthetic repository asset, uploads
fixtures/code/vuln-demo.zip for scanning with all tools, waits for the containerized worker and prints
the per-tool status; then runs one federation round (uses the HTTP nodes if the API is configured so).
"""

import json
import os
import sys
import time
from pathlib import Path

import httpx

API = os.environ.get("CS_API", "http://127.0.0.1:8000")
ZIP = Path(__file__).resolve().parents[2] / "fixtures" / "code" / "vuln-demo.zip"


def main() -> None:
    pw = os.environ.get("CS_DEMO_PASSWORD")
    if not pw:
        sys.exit("set CS_DEMO_PASSWORD")
    c = httpx.Client(base_url=API, timeout=30)
    r = c.post("/api/auth/login", json={"email": "owner@demo-a.test", "password": pw})
    r.raise_for_status()
    c.headers["X-CSRF-Token"] = c.cookies["cs_csrf"]
    a = c.post(
        "/api/assets",
        json={"type": "repository", "name": f"smoke repo {int(time.time())}", "criticality": 3, "exposure": "internal"},
    ).json()
    c.post(
        f"/api/assets/{a['id']}/authorize", json={"scope": "合成測試程式碼，僅靜態掃描", "attest": True}
    ).raise_for_status()
    job = c.post(
        "/api/analyses/code-scan",
        data={
            "asset_id": a["id"],
            "tools": json.dumps(["gitleaks", "semgrep", "osv-scanner", "trivy"]),
            "data_origin": "synthetic",
        },
        files={"file": ("vuln-demo.zip", ZIP.read_bytes(), "application/zip")},
    )
    job.raise_for_status()
    aid = job.json()["id"]
    for _ in range(90):
        res = c.get(f"/api/analyses/{aid}").json()
        if res["status"] not in ("queued", "running"):
            break
        time.sleep(2)
    print("scan status:", res["status"])
    for name, st in res.get("job", {}).get("tool_status", {}).items():
        print(f"  {name:20s} {st['state']:12s} v={st['version']!s:30.30s} results={st['result_count']} {st['reason']}")
    rules = sorted({f["rule_id"] for f in res.get("findings", [])})
    print("rules:", ", ".join(rules))
    fed = c.post("/api/federation/rounds", json={"label": "smoke", "k_min": 3}).json()
    print(
        "federation:",
        fed.get("status"),
        "nodes:",
        fed.get("nodes"),
        "participants:",
        fed.get("participant_count"),
        "alerts:",
        [x["category"] for x in fed.get("alerts", [])],
        "bytes:",
        fed.get("bytes_sent"),
    )


if __name__ == "__main__":
    main()
