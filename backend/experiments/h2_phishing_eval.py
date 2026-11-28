"""H2 ablation on the synthetic phishing_zh_v1 dataset (SIMULATED, author-written data -> optimistic bias).

Conditions (rule subsets) and the PRE-REGISTERED decision rule (docs/EXPERIMENT_PLAN.md):
  predict phishing  <=>  >=1 finding with severity high/critical  OR  >=2 findings with severity medium,
  counting only findings whose rule belongs to the condition's subset.
"""

import json
import time

from common import REPO, env_info, file_sha256, prf, write

from app.analyzers.message_url import analyze_message

DATA = REPO / "fixtures" / "datasets" / "phishing_zh_v1.jsonl"
CONDITIONS = {
    "intel_only": lambda r: r.startswith("INTEL-"),
    "url_rules_only": lambda r: r.startswith("URL-"),
    "text_rules_only": lambda r: r.startswith("MSG-"),
    "combined": lambda r: True,
}


def predict(findings, keep) -> bool:
    sel = [f for f in findings if keep(f.rule_id)]
    return any(f.severity in ("high", "critical") for f in sel) or sum(f.severity == "medium" for f in sel) >= 2


def main() -> None:
    rows = [json.loads(line) for line in DATA.read_text(encoding="utf-8").splitlines() if line.strip()]
    results = {c: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "errors": []} for c in CONDITIONS}
    per_channel: dict = {}
    latencies = []
    for row in rows:
        t = time.perf_counter()
        res = analyze_message(row["text"], row.get("sender", ""), row["channel"])
        latencies.append((time.perf_counter() - t) * 1000)
        truth = row["label"] == "phishing"
        for c, keep in CONDITIONS.items():
            pred = predict(res.findings, keep)
            key = ("tp" if truth else "fp") if pred else ("fn" if truth else "tn")
            results[c][key] += 1
            if key in ("fp", "fn"):
                results[c]["errors"].append({"id": row["id"], "type": key})
            if c == "combined":
                ch = per_channel.setdefault(row["channel"], {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
                ch[key] += 1
    for c in results:
        r = results[c]
        r.update(prf(r["tp"], r["fp"], r["fn"]))
        r["false_positive_rate"] = round(r["fp"] / (r["fp"] + r["tn"]), 4) if r["fp"] + r["tn"] else 0.0
    for ch in per_channel.values():
        ch.update(prf(ch["tp"], ch["fp"], ch["fn"]))
    latencies.sort()
    out = {
        "experiment": "H2 multi-signal phishing detection (ablation)",
        "status": "simulated (synthetic author-written dataset; optimistic bias, not real-world performance)",
        "dataset": {
            "path": str(DATA.relative_to(REPO)),
            "sha256": file_sha256(DATA),
            "n": len(rows),
            "positives": sum(r["label"] == "phishing" for r in rows),
        },
        "decision_rule": "phishing if >=1 high/critical OR >=2 medium findings within the condition's rule subset",
        "conditions": results,
        "combined_per_channel": per_channel,
        "latency_ms": {"median": round(latencies[len(latencies) // 2], 3), "max": round(latencies[-1], 3)},
        "env": env_info(),
    }
    print(
        json.dumps(
            {c: {k: v for k, v in r.items() if k != "errors"} for c, r in results.items()}, ensure_ascii=False, indent=1
        )
    )
    print("written:", write("h2_phishing_eval", out))


if __name__ == "__main__":
    main()
