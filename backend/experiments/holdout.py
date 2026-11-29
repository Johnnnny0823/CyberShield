"""External datasets with a dev / temporal-holdout split (docs/EVALUATION_PROTOCOL.md, v2 2026-11-29).

  uv run --project .. python holdout.py fetch tw165|tranco|govtw   # download OUTSIDE the repo, register hashes
  uv run --project .. python holdout.py eval --split dev [--show-misses]
  uv run --project .. python holdout.py eval --split holdout        # each holdout window can be used ONCE

Task evaluated: DOMAIN-ONLY recognition with URL heuristics (no paths, no page content, no message text; threat-intel
matching disabled). Positives: 165「遭停止解析涉詐網站」(data.gov.tw 176455). Negatives (for false-positive rate and
precision): Tranco top sites (research popularity list, NOT a benign label) and the government website list
(data.gov.tw 12603, official but only *.gov.tw). Every run is stored in its own file with full provenance.
"""

import argparse
import csv
import datetime as dt
import hashlib
import importlib.metadata as md
import io
import json
import os
import platform
import re
import subprocess
import sys
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.analyzers.message_url import ParsedURL, analyze_url  # noqa: E402
from app.config import REPO_ROOT  # noqa: E402

REGISTRY = REPO_ROOT / "fixtures" / "datasets" / "external_registry.json"
RESULTS = REPO_ROOT / "docs" / "results" / "external"
DATA_DIR = Path(os.environ.get("CS_EXTERNAL_DATA_DIR") or Path.home() / ".cybershield" / "datasets")
RULE_FILES = [
    REPO_ROOT / "backend/app/analyzers/message_url.py",
    REPO_ROOT / "fixtures/rules/message_rules.json",
    REPO_ROOT / "fixtures/rules/public_suffix.json",
    REPO_ROOT / "fixtures/intel/brands.json",
]
TRANCO_TOP = 10_000  # negatives: top-N of the Tranco list
SOURCES = {
    "tw165": {
        "title": "165反詐騙諮詢專線_遭停止解析涉詐網站（內政部警政署）",
        "source": "https://data.gov.tw/dataset/176455",
        "download": "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/EE729886-B4AC-4667-80B2-347102658458/download",
        "license": "政府資料開放授權條款第1版（需標示來源：內政部警政署）",
        "label": "positive: domains suspended by police under 詐欺犯罪危害防制條例 §42 (official, real)",
        # Protocol fixed on 2026-11-29 when the latest published month was 11510.
        "dev_until": "11510",
        "holdout_from": "11511",
    },
    "tranco": {
        "title": "Tranco top sites list",
        "source": "https://tranco-list.eu/",
        "download": "https://tranco-list.eu/top-1m.csv.zip",
        "license": "Research use with citation (Le Pochat et al., NDSS 2019); built from upstream lists incl. Cloudflare Radar (CC BY-NC 4.0) → non-commercial use only",
        "label": "negative PROXY: popularity, not a benign verdict; domains also in tw165 are removed",
    },
    "govtw": {
        "title": "政府一、二級機關(含地方政府)全球資訊網網址",
        "source": "https://data.gov.tw/dataset/12603",
        "download": "https://www.gov.tw/govorgan.csv",
        "license": "政府資料開放授權條款第1版",
        "label": "negative: official government websites (credible label; biased to *.gov.tw; dataset no longer updated)",
    },
}


# ----------------------------------------------------------------------------- registry & provenance
def load_registry() -> dict:
    r = json.loads(REGISTRY.read_text(encoding="utf-8")) if REGISTRY.exists() else {}
    r.setdefault("datasets", {})
    r.setdefault("holdout_runs", [])
    r.setdefault("holdout_spent_through", None)
    return r


def save_registry(r: dict) -> None:
    REGISTRY.write_text(json.dumps(r, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def rules_version() -> str:
    h = hashlib.sha256()
    for f in RULE_FILES:
        h.update(f.read_bytes())
    return h.hexdigest()[:16]


def provenance() -> dict:
    def git(*a):
        try:
            return subprocess.run(["git", "-c", f"safe.directory={REPO_ROOT.as_posix()}", *a], cwd=REPO_ROOT,
                                  capture_output=True, text=True, timeout=20).stdout.strip()  # fmt: skip
        except Exception:  # noqa: BLE001
            return ""

    deps = {}
    for p in ("tldextract", "idna", "sqlalchemy", "fastapi"):
        try:
            deps[p] = md.version(p)
        except md.PackageNotFoundError:
            deps[p] = None
    return {
        "git_commit": git("rev-parse", "HEAD"),
        "git_dirty": bool(git("status", "--porcelain", "--", "backend/app", "fixtures/rules", "fixtures/intel")),
        "rules_version": rules_version(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "dependencies": deps,
    }


def _download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "CyberShield-research-prototype/0.1"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=180) as r:  # noqa: S310 - fixed public dataset URLs
        return r.read()


def fetch(name: str) -> None:
    src = SOURCES[name]
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    today = dt.date.today().isoformat()
    data = _download(src["download"])
    path = DATA_DIR / f"{name}_{today}{'.zip' if name == 'tranco' else '.csv'}"
    path.write_bytes(data)
    entry = {k: v for k, v in src.items() if k != "download"}
    entry.update({"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), "retrieved_at": today})
    if name == "tw165":
        months = Counter(r["民國年月"] for r in _rows_tw165(data))
        entry.update({"rows": sum(months.values()), "latest_month": max(months)})
    else:
        entry["domains"] = len(_negatives(name, data))
    reg = load_registry()
    reg["datasets"][name] = entry
    save_registry(reg)
    print(json.dumps(entry, ensure_ascii=False, indent=1))


# ----------------------------------------------------------------------------- loading
def _clean(d: str) -> str:
    d = d.strip().lower().rstrip(".")
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0]
    return d.removeprefix("www.")


def _rows_tw165(data: bytes) -> list[dict]:
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))


def _negatives(name: str, data: bytes) -> list[str]:
    if name == "tranco":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            text = z.read(z.namelist()[0]).decode("utf-8")
        out = []
        for line in text.splitlines()[:TRANCO_TOP]:
            parts = line.split(",")
            if len(parts) == 2:
                out.append(_clean(parts[1]))
        return out
    text = data.decode("utf-8-sig", errors="replace")
    urls = re.findall(r"https?://[^\s,\"]+", text)
    return sorted({_clean(u) for u in urls if _clean(u)})


def _load(reg: dict, name: str) -> bytes:
    meta = reg["datasets"].get(name)
    if not meta:
        sys.exit(f"run `fetch {name}` first")
    data = (DATA_DIR / meta["file"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        sys.exit(f"{name}: dataset file does not match the registered hash")
    return data


def registered(domain: str) -> str:
    try:
        return ParsedURL("http://" + domain).registered or domain
    except Exception:  # noqa: BLE001
        return domain


def stem(domain: str) -> str:
    """Campaign-ish stem: registrable label without digits/hyphens (e.g. 'abc-123.top' → 'abc')."""
    label = registered(domain).split(".")[0]
    return re.sub(r"[\d-]+", "", label)


# ----------------------------------------------------------------------------- scoring
def flagged(domain: str) -> tuple[bool, bool, set[str]]:
    fs = [f for f in analyze_url(f"https://{domain}/", 0)[0] if not f.rule_id.startswith("INTEL-")]
    sev = [f.severity for f in fs]
    primary = any(s in ("high", "critical") for s in sev) or sev.count("medium") >= 2  # same rule as H2
    return primary, bool(fs), {f.rule_id for f in fs}


def score(domains: list[str]) -> dict:
    tp = anyf = 0
    hits = Counter()
    misses = []
    for d in domains:
        p, a, rules = flagged(d)
        tp += p
        anyf += a
        hits.update(rules)
        if not p and len(misses) < 30:
            misses.append(d)
    n = len(domains)
    return {"n": n, "flagged_primary": tp, "flagged_any": anyf, "rule_hits": dict(hits.most_common()),
            "rate_primary": round(tp / n, 4) if n else None, "rate_any": round(anyf / n, 4) if n else None,
            "_misses": misses}  # fmt: skip


def evaluate(split: str, show_misses: bool) -> dict:
    reg = load_registry()
    meta = reg["datasets"].get("tw165")
    if not meta:
        sys.exit("run `fetch tw165` first")
    rows = _rows_tw165(_load(reg, "tw165"))
    dev_rows = [r for r in rows if r["民國年月"] <= meta["dev_until"]]
    dev_domains = {_clean(r["網域"]) for r in dev_rows if _clean(r["網域"])}
    leakage = None
    if split == "dev":
        pos_rows = dev_rows
    else:
        if show_misses:
            sys.exit("misses are never shown for the holdout split")
        freeze = reg.get("holdout_freeze")  # docs/HOLDOUT_FREEZE.md: the version fixed BEFORE the data was published
        if freeze:
            if rules_version() != freeze["rules_version"]:
                sys.exit(f"rules {rules_version()} differ from the frozen version {freeze['rules_version']}; "
                         "evaluate the frozen tag, or record a new freeze before the data is published")  # fmt: skip
            if provenance()["git_dirty"]:
                sys.exit(
                    "uncommitted changes under backend/app or fixtures/rules|intel; holdout runs need a clean tree"
                )
        start = reg.get("holdout_spent_through")
        start = str(int(start) + 1) if start else meta["holdout_from"]
        pos_rows = [r for r in rows if r["民國年月"] >= start]
        if not pos_rows:
            sys.exit(f"no unused holdout data (next window starts at {start}); fetch again after it is published")
    pos = sorted({_clean(r["網域"]) for r in pos_rows if _clean(r["網域"])})
    if split == "holdout":
        dev_reg = {registered(d) for d in dev_domains}
        dev_stems = {stem(d) for d in dev_domains if len(stem(d)) >= 4}
        exact = [d for d in pos if d in dev_domains]
        same_reg = [d for d in pos if d not in dev_domains and registered(d) in dev_reg]
        same_stem = [
            d
            for d in pos
            if d not in dev_domains and registered(d) not in dev_reg and len(stem(d)) >= 4 and stem(d) in dev_stems
        ]
        leakage = {"exact_overlap_removed": len(exact), "same_registered_domain_removed": len(same_reg),
                   "same_stem_kept_but_reported": len(same_stem)}  # fmt: skip
        pos = [d for d in pos if d not in dev_domains and registered(d) not in dev_reg]
    tw165_all = {_clean(r["網域"]) for r in rows}
    negatives = {}
    for name in ("tranco", "govtw"):
        if name in reg["datasets"]:
            neg = [d for d in _negatives(name, _load(reg, name)) if d and d not in tw165_all]
            negatives[name] = score(sorted(set(neg)))
    p = score(pos)
    months = sorted({r["民國年月"] for r in pos_rows})
    result = {
        "run_id": dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ"),
        "task": "domain-only recognition (URL heuristics; threat intel OFF)",
        "split": split,
        "months": [months[0], months[-1]] if months else None,
        "decision_rule": "flag if any URL heuristic finding is high/critical or >= 2 are medium (H2 rule, fixed)",
        "provenance": provenance(),
        "datasets": {
            k: {
                kk: reg["datasets"][k].get(kk)
                for kk in ("title", "source", "license", "label", "sha256", "retrieved_at")
            }
            for k in ["tw165", *negatives]
        },  # fmt: skip
        "positives": {k: v for k, v in p.items() if not k.startswith("_")},
        "negatives": {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in negatives.items()},
        "leakage": leakage,
    }
    for name, nv in negatives.items():  # precision with each negative set at the empirical class sizes
        fp = nv["flagged_primary"]
        tp = p["flagged_primary"]
        result["negatives"][name]["precision_primary"] = round(tp / (tp + fp), 4) if (tp + fp) else None
    if split == "dev":
        by_cat = Counter(r["網站性質"] or "未標示" for r in pos_rows)
        result["positive_categories"] = dict(by_cat.most_common())
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"{result['run_id']}_tw165_{split}.json"
    n = 1
    while out.exists():  # never overwrite a previous run, even within the same second
        out = RESULTS / f"{result['run_id']}-{n}_tw165_{split}.json"
        n += 1
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")  # never overwritten
    if split == "holdout":
        reg["holdout_runs"].append({"run_id": result["run_id"], "months": result["months"], "rules_version": rules_version(),
                                    "file": out.name, "recall_primary": p["rate_primary"]})  # fmt: skip
        reg["holdout_spent_through"] = months[-1]
        save_registry(reg)
    sys.stdout.reconfigure(encoding="utf-8")
    print(
        json.dumps(
            {k: v for k, v in result.items() if k not in ("provenance", "datasets")}, ensure_ascii=False, indent=1
        )
    )
    print("saved:", out.relative_to(REPO_ROOT))
    if show_misses:
        print("sample misses (dev only):", p["_misses"])
    return result


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("dataset", choices=sorted(SOURCES))
    e = sub.add_parser("eval")
    e.add_argument("dataset", nargs="?", default="tw165", choices=["tw165"])
    e.add_argument("--split", choices=["dev", "holdout"], required=True)
    e.add_argument("--show-misses", action="store_true")
    a = ap.parse_args()
    if a.cmd == "fetch":
        fetch(a.dataset)
    else:
        evaluate(a.split, a.show_misses)


if __name__ == "__main__":
    main()
