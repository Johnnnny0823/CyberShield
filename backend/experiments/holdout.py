"""External datasets with a dev / temporal-holdout split (docs/EVALUATION_PROTOCOL.md).

  uv run --project .. python holdout.py fetch tw165            # download to a folder OUTSIDE the repo, register hash
  uv run --project .. python holdout.py eval tw165 --split dev  # repeatable; may list misses (--show-misses)
  uv run --project .. python holdout.py eval tw165 --split holdout
        # once per frozen rules version; aggregates only; refuses to run before holdout data exists

tw165 = 165 反詐騙諮詢專線「遭停止解析涉詐網站」(data.gov.tw 176455, 政府資料開放授權條款第 1 版, monthly).
Only domains are published, so it measures URL HEURISTICS on real fraud domains (threat-intel matching is disabled:
the same source may later be imported as intel, which would make the test trivial). Positives only: recall, no FPR.
"""

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import sys
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.analyzers.message_url import analyze_url  # noqa: E402
from app.config import REPO_ROOT  # noqa: E402

REGISTRY = REPO_ROOT / "fixtures" / "datasets" / "external_registry.json"
RESULTS = REPO_ROOT / "docs" / "results"
DATA_DIR = Path(os.environ.get("CS_EXTERNAL_DATA_DIR") or Path.home() / ".cybershield" / "datasets")
RULE_FILES = [
    REPO_ROOT / "backend/app/analyzers/message_url.py",
    REPO_ROOT / "fixtures/rules/message_rules.json",
    REPO_ROOT / "fixtures/rules/public_suffix.json",
    REPO_ROOT / "fixtures/intel/brands.json",
]
TW165 = {
    "name": "tw165",
    "title": "165反詐騙諮詢專線_遭停止解析涉詐網站",
    "source": "https://data.gov.tw/dataset/176455",
    "download": "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/EE729886-B4AC-4667-80B2-347102658458/download",
    "license": "政府資料開放授權條款第1版（與 CC BY 4.0 相容；需標示來源：內政部警政署）",
    # Protocol fixed on 2026-11-29: the latest published month was 11510. Holdout = months that did not exist yet.
    "dev_until": "11510",
    "holdout_from": "11511",
}


def rules_version() -> str:
    h = hashlib.sha256()
    for f in RULE_FILES:
        h.update(f.read_bytes())
    return h.hexdigest()[:16]


def load_registry() -> dict:
    return (
        json.loads(REGISTRY.read_text(encoding="utf-8")) if REGISTRY.exists() else {"datasets": {}, "holdout_runs": []}
    )


def save_registry(r: dict) -> None:
    REGISTRY.write_text(json.dumps(r, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def fetch() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    today = dt.date.today().isoformat()
    path = DATA_DIR / f"tw165_{today}.csv"
    req = urllib.request.Request(TW165["download"], headers={"User-Agent": "CyberShield-research-prototype/0.1"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - fixed government URL
        data = r.read()
    path.write_bytes(data)
    rows = list(csv.DictReader(path.read_text(encoding="utf-8-sig").splitlines()))
    months = Counter(r["民國年月"] for r in rows)
    reg = load_registry()
    reg["datasets"]["tw165"] = {
        **{k: TW165[k] for k in ("title", "source", "license", "dev_until", "holdout_from")},
        "file": path.name,  # stored outside the repository (CS_EXTERNAL_DATA_DIR)
        "sha256": hashlib.sha256(data).hexdigest(),
        "rows": len(rows),
        "rows_dev": sum(n for m, n in months.items() if m <= TW165["dev_until"]),
        "rows_holdout": sum(n for m, n in months.items() if m >= TW165["holdout_from"]),
        "latest_month": max(months),
        "retrieved_at": today,
    }
    save_registry(reg)
    print(json.dumps(reg["datasets"]["tw165"], ensure_ascii=False, indent=1))


def flagged(domain: str) -> tuple[bool, bool, set[str]]:
    fs = [f for f in analyze_url(f"https://{domain}/", 0)[0] if not f.rule_id.startswith("INTEL-")]
    sev = [f.severity for f in fs]
    primary = any(s in ("high", "critical") for s in sev) or sev.count("medium") >= 2  # same rule as H2
    return primary, bool(fs), {f.rule_id for f in fs}


def evaluate(split: str, show_misses: bool) -> None:
    reg = load_registry()
    meta = reg["datasets"].get("tw165")
    if not meta:
        sys.exit("run `fetch tw165` first")
    path = DATA_DIR / meta["file"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != meta["sha256"]:
        sys.exit("dataset file does not match the registered hash")
    rows = list(csv.DictReader(path.read_text(encoding="utf-8-sig").splitlines()))
    if split == "dev":
        rows = [r for r in rows if r["民國年月"] <= meta["dev_until"]]
    else:
        rows = [r for r in rows if r["民國年月"] >= meta["holdout_from"]]
        if not rows:
            sys.exit(
                f"no holdout data yet (holdout starts at {meta['holdout_from']}); fetch again after it is published"
            )
        version = rules_version()
        if any(x["dataset"] == "tw165" and x["rules_version"] == version for x in reg["holdout_runs"]):
            sys.exit(f"holdout already evaluated for rules version {version}; change rules (new version) to run again")
        if show_misses:
            sys.exit("misses are never shown for the holdout split")
    seen, per_cat, rule_hits = set(), Counter(), Counter()
    tp = tp_any = 0
    misses = []
    for r in rows:
        d = r["網域"].strip().lower()
        if not d or d in seen:
            continue
        seen.add(d)
        primary, anyf, rules = flagged(d)
        cat = r["網站性質"] or "未標示"
        per_cat[(cat, "n")] += 1
        per_cat[(cat, "tp")] += primary
        tp += primary
        tp_any += anyf
        rule_hits.update(rules)
        if not primary and len(misses) < 30:
            misses.append(d)
    n = len(seen)
    cats = sorted({c for c, _ in per_cat}, key=lambda c: -per_cat[(c, "n")])
    result = {
        "dataset": "tw165",
        "split": split,
        "rules_version": rules_version(),
        "run_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "unique_domains": n,
        "recall_primary": round(tp / n, 4) if n else None,
        "recall_any_finding": round(tp_any / n, 4) if n else None,
        "recall_by_category": {
            c: {"n": per_cat[(c, "n")], "recall": round(per_cat[(c, "tp")] / per_cat[(c, "n")], 4)} for c in cats
        },
        "rule_hits": dict(rule_hits.most_common()),
        "decision_rule": "flag if any URL heuristic finding is high/critical or >= 2 are medium (H2 rule); INTEL-* excluded",
        "limitations": "positives only (no false-positive rate); domains only (no paths, no message text)",
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"external_tw165_{split}.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    if split == "holdout":
        reg["holdout_runs"].append(
            {k: result[k] for k in ("dataset", "rules_version", "run_at", "unique_domains", "recall_primary")}
        )
        save_registry(reg)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "rule_hits"}, ensure_ascii=False, indent=1))
    if show_misses:
        print("sample misses (dev only):", misses)


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("dataset", choices=["tw165"])
    e = sub.add_parser("eval")
    e.add_argument("dataset", choices=["tw165"])
    e.add_argument("--split", choices=["dev", "holdout"], required=True)
    e.add_argument("--show-misses", action="store_true")
    a = p.parse_args()
    if a.cmd == "fetch":
        fetch()
    else:
        evaluate(a.split, a.show_misses)


if __name__ == "__main__":
    main()
