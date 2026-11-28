"""H4 static audit coverage on synthetic ai_tools_v1 (SIMULATED; same author as rules -> optimistic).

Per case: detected = expected rule IDs found. Benign case false positive = any high/critical finding.
"""

import json
import time
from collections import defaultdict

from common import REPO, env_info, file_sha256, write

from app.analyzers.archive import single_text
from app.analyzers.mcp_audit import audit as mcp_audit
from app.analyzers.skill_audit import audit_bundle

DATA = REPO / "fixtures" / "datasets" / "ai_tools_v1.json"


def main() -> None:
    d = json.loads(DATA.read_text(encoding="utf-8"))
    cases = []
    for s in d["skills"]:
        cases.append(
            ("skill", s["id"], s["expect"], lambda s=s: audit_bundle(single_text("SKILL.md", s["text"].encode())))
        )
    for m in d["mcp"]:
        cases.append(("mcp_config", m["id"], m["expect"], lambda m=m: mcp_audit(json.dumps(m["config"]), "")[0]))
    for t in d["tools"]:
        cases.append(("mcp_tool", t["id"], t["expect"], lambda t=t: mcp_audit("", json.dumps([t["tool"]]))[0]))
    per_rule = defaultdict(lambda: {"expected": 0, "detected": 0})
    benign = {"n": 0, "false_positive": 0, "fp_cases": []}
    misses, lat = [], []
    for kind, cid, expect, run in cases:
        t0 = time.perf_counter()
        res = run()
        lat.append((time.perf_counter() - t0) * 1000)
        got = {f.rule_id for f in res.findings}
        if not expect:
            benign["n"] += 1
            high = [f.rule_id for f in res.findings if f.severity in ("high", "critical")]
            if high:
                benign["false_positive"] += 1
                benign["fp_cases"].append({"id": cid, "rules": high})
        for r in expect:
            per_rule[r]["expected"] += 1
            if r in got:
                per_rule[r]["detected"] += 1
            else:
                misses.append({"id": cid, "kind": kind, "missed": r})
    for v in per_rule.values():
        v["recall"] = round(v["detected"] / v["expected"], 4)
    total_exp = sum(v["expected"] for v in per_rule.values())
    total_det = sum(v["detected"] for v in per_rule.values())
    lat.sort()
    out = {
        "experiment": "H4 static audit coverage for Skills / MCP",
        "status": "simulated (synthetic author-written fixtures; measures coverage of known patterns only)",
        "dataset": {"path": str(DATA.relative_to(REPO)), "sha256": file_sha256(DATA), "cases": len(cases)},
        "overall_recall": round(total_det / total_exp, 4) if total_exp else None,
        "per_rule": dict(sorted(per_rule.items())),
        "benign": {**benign, "false_positive_rate": round(benign["false_positive"] / benign["n"], 4)},
        "misses": misses,
        "latency_ms": {"median": round(lat[len(lat) // 2], 3), "max": round(lat[-1], 3)},
        "env": env_info(),
    }
    print(json.dumps({k: out[k] for k in ("overall_recall", "benign", "misses")}, ensure_ascii=False, indent=1))
    print("written:", write("h4_ai_tools_eval", out))


if __name__ == "__main__":
    main()
