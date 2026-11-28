"""CyberShield Security Lab (Phase 2 P5/M5). SIMULATION on three synthetic companies in an isolated database.

Runs the REAL API (FastAPI TestClient) and worker against `cybershield_lab` (schema is dropped and rebuilt — never
point this at a database you care about), then measures:
  detection P/R/F1 per company and item type (pre-registered rules below), code-scan rule recall,
  ranking sanity (critical/internet assets first), tenant-isolation probes, federation round == SQL plaintext truth,
  latency per analysis, and AI usage cost (no LLM is called, so 0 by construction).
Decision rules (same as H2/H4): message risky <=> >=1 high/critical or >=2 medium findings;
skill/MCP/tool item risky <=> any high/critical finding.
"""

import json
import os
import re
import subprocess
import sys
import time

from common import REPO, env_info, prf, write

BACKEND = REPO / "backend"
sys.path.insert(0, str(BACKEND))
from app.config import get_settings  # noqa: E402

base = get_settings()
LAB_APP = re.sub(r"/cybershield(\?|$)", r"/cybershield_lab\1", base.database_url)
LAB_ADMIN = re.sub(r"/cybershield(\?|$)", r"/cybershield_lab\1", base.admin_database_url)
if not LAB_APP.endswith("cybershield_lab"):
    sys.exit("refusing: could not derive lab DB URL")
os.environ.update(
    {
        "CS_DATABASE_URL": LAB_APP,
        "CS_ADMIN_DATABASE_URL": LAB_ADMIN,
        "CS_MIGRATION_URL": LAB_ADMIN,
        "CS_COOKIE_SECURE": "false",
        "CS_FEDERATION_NODE_URLS": "",
    }
)
get_settings.cache_clear()

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.main import create_app  # noqa: E402
from app.models import Membership, Tenant, User  # noqa: E402
from app.security import hash_password, new_token  # noqa: E402
from app.worker import process_one  # noqa: E402

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def reset_db() -> None:
    eng = create_engine(LAB_ADMIN)
    with eng.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
        c.execute(text("GRANT USAGE ON SCHEMA public TO cs_app"))
    eng.dispose()
    for cmd in (["-m", "alembic", "upgrade", "head"], ["-m", "app.cli", "kb-import"]):
        subprocess.run([sys.executable, *cmd], cwd=BACKEND, check=True, env=os.environ, capture_output=True)


def make_company(name: str) -> tuple[str, str, str]:
    eng = create_engine(LAB_ADMIN)
    pw = new_token()
    email = f"owner-{re.sub(r'[^a-z]', '', name.lower())[:8] or 'lab'}-{new_token()[:6].lower()}@lab.test"
    with Session(eng) as s:
        t = Tenant(name=name, data_origin="synthetic", federation_opt_in=True)
        u = User(email=email, display_name=name, password_hash=hash_password(pw))
        s.add_all([t, u])
        s.flush()
        s.add(Membership(user_id=u.id, tenant_id=t.id, role="owner"))
        s.commit()
        tid = str(t.id)
    eng.dispose()
    return tid, email, pw


def client_for(email: str, pw: str) -> TestClient:
    c = TestClient(create_app())
    assert c.post("/api/auth/login", json={"email": email, "password": pw}).status_code == 200
    c.headers["X-CSRF-Token"] = c.cookies["cs_csrf"]
    return c


def risky_message(findings) -> bool:
    return any(SEV[f["severity"]] >= 3 for f in findings) or sum(f["severity"] == "medium" for f in findings) >= 2


def risky_item(findings) -> bool:
    return any(SEV[f["severity"]] >= 3 for f in findings)


def main() -> None:
    t0 = time.perf_counter()
    reset_db()
    scen = json.loads((REPO / "fixtures" / "lab" / "scenarios.json").read_text(encoding="utf-8"))
    msgs = {
        r["id"]: r
        for r in map(
            json.loads, (REPO / "fixtures/datasets/phishing_zh_v1.jsonl").read_text(encoding="utf-8").splitlines()
        )
    }
    tools = json.loads((REPO / "fixtures/datasets/ai_tools_v1.json").read_text(encoding="utf-8"))
    out: dict = {"companies": {}, "latency_ms": {}}
    lat: dict[str, list[float]] = {"message": [], "skill": [], "mcp": [], "code_scan": []}
    clients, tenants = {}, {}
    for comp in scen["companies"]:
        tid, email, pw = make_company(comp["name"])
        c = client_for(email, pw)
        clients[comp["key"]], tenants[comp["key"]] = c, tid
        res: dict = {"tenant": comp["name"]}
        assets = {}
        for a in comp["assets"]:
            body = {k: a[k] for k in ("type", "name", "criticality", "exposure")}
            assets[a["name"]] = c.post("/api/assets", json=body).json()
            if a.get("code_zip"):
                aid = assets[a["name"]]["id"]
                c.post(
                    f"/api/assets/{aid}/authorize",
                    json={"scope": "Security Lab 合成程式碼，僅靜態掃描", "attest": True},
                )
                t = time.perf_counter()
                r = c.post(
                    "/api/analyses/code-scan",
                    data={"asset_id": aid, "tools": "[]", "data_origin": "synthetic"},
                    files={"file": ("src.zip", (REPO / a["code_zip"]).read_bytes())},
                )
                while process_one():
                    pass
                lat["code_scan"].append((time.perf_counter() - t) * 1000)
                got = {f["rule_id"] for f in c.get(f"/api/analyses/{r.json()['id']}").json()["findings"]}
                exp = set(a["expect_rules"])
                res.setdefault("code_scan", []).append(
                    {
                        "asset": a["name"],
                        "expected": sorted(exp),
                        "detected": sorted(got & exp),
                        "rule_recall": round(len(got & exp) / len(exp), 3),
                        "extra_rules": sorted(got - exp),
                    }
                )
        mail = next((x for x in comp["assets"] if x.get("receives") == "messages"), None)
        if comp.get("messages"):
            tp = fp = fn = tn = 0
            for mid in comp["messages"]:
                m = msgs[mid]
                t = time.perf_counter()
                a = c.post(
                    "/api/analyses/message",
                    json={
                        "text": m["text"],
                        "sender": m.get("sender", ""),
                        "channel": m["channel"],
                        "data_origin": "synthetic",
                        "asset_id": assets[mail["name"]]["id"],
                    },
                ).json()
                lat["message"].append((time.perf_counter() - t) * 1000)
                pred, truth = risky_message(a["findings"]), m["label"] == "phishing"
                tp += pred and truth
                fp += pred and not truth
                fn += (not pred) and truth
                tn += (not pred) and not truth
            res["messages"] = {"n": len(comp["messages"]), "tp": tp, "fp": fp, "fn": fn, "tn": tn, **prf(tp, fp, fn)}
        if comp.get("skills"):
            for kind, items in (("skills", tools["skills"]), ("mcp", tools["mcp"]), ("tools", tools["tools"])):
                tp = fp = fn = tn = 0
                for it in items:
                    t = time.perf_counter()
                    if kind == "skills":
                        a = c.post(
                            "/api/analyses/skill",
                            data={"data_origin": "synthetic"},
                            files={"file": ("SKILL.md", it["text"].encode())},
                        ).json()
                        lat["skill"].append((time.perf_counter() - t) * 1000)
                    else:
                        payload = (
                            {"config_json": json.dumps(it["config"])}
                            if kind == "mcp"
                            else {"tools_json": json.dumps([it["tool"]])}
                        )
                        a = c.post("/api/analyses/mcp", json={**payload, "data_origin": "synthetic"}).json()
                        lat["mcp"].append((time.perf_counter() - t) * 1000)
                    pred, truth = risky_item(a["findings"]), bool(it["expect"])
                    tp += pred and truth
                    fp += pred and not truth
                    fn += (not pred) and truth
                    tn += (not pred) and not truth
                res[kind] = {"n": len(items), "tp": tp, "fp": fp, "fn": fn, "tn": tn, **prf(tp, fp, fn)}
        top = c.get("/api/dashboard").json()["top_findings"][:5]
        res["top5_priorities"] = [f["priority"] for f in top]
        out["companies"][comp["key"]] = res

    # tenant isolation probes: every company tries to read every other company's findings
    probes = violations = 0
    for k, c in clients.items():
        for other, oc in clients.items():
            if other == k:
                continue
            for f in oc.get("/api/findings", params={"status": "", "limit": 50}).json():
                probes += 1
                violations += c.get(f"/api/findings/{f['id']}").status_code != 404
    out["tenant_isolation"] = {"cross_tenant_probes": probes, "violations": violations}

    # authorized secure aggregation vs SQL plaintext truth
    rnd = clients["A"].post("/api/federation/rounds", json={"k_min": 3, "label": "security lab"}).json()
    eng = create_engine(LAB_ADMIN)
    with eng.connect() as conn:
        truth = conn.execute(
            text(
                "SELECT count(*) FROM findings WHERE source_module='message_url' AND rule_id NOT LIKE 'URL-%' "
                "AND rule_id NOT LIKE 'INTEL-%' AND status <> 'false_positive'"
            )
        ).scalar()
        rows = conn.execute(text("SELECT count(*) FROM findings")).scalar()
    eng.dispose()
    out["federation"] = {
        "status": rnd["status"],
        "phishing_total": rnd["totals"]["phishing"]["total"],
        "plaintext_truth": truth,
        "equal": rnd["totals"]["phishing"]["total"] == truth,
        "timings_ms": rnd.get("timings_ms"),
        "bytes_sent": rnd.get("bytes_sent"),
    }
    out["latency_ms"] = {
        k: {"n": len(v), "median": round(sorted(v)[len(v) // 2], 1) if v else None} for k, v in lat.items()
    }
    out["cost"] = {
        "llm_calls": 0,
        "llm_cost": 0,
        "note": "No LLM is integrated (ADR-020); AI explanations are templates.",
        "findings_rows": rows,
        "wall_seconds": round(time.perf_counter() - t0, 1),
    }
    payload = {
        "experiment": "CyberShield Security Lab",
        "status": "simulated (synthetic companies, author-written labels, single machine)",
        "scenarios_version": scen["_meta"]["version"],
        "results": out,
        "env": env_info(),
    }
    print(json.dumps(out, ensure_ascii=False, indent=1)[:3000])
    print("written:", write("security_lab", payload))


if __name__ == "__main__":
    main()
