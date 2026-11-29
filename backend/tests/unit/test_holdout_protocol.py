"""docs/EVALUATION_PROTOCOL.md v2: each temporal holdout window is used once (whatever the rules version),
dev/holdout overlap is removed, runs are never overwritten and carry provenance."""

import csv
import hashlib
import importlib.util
import json

import pytest

from app.config import REPO_ROOT

pytestmark = pytest.mark.nodb


@pytest.fixture
def ho(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("holdout", REPO_ROOT / "backend/experiments/holdout.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "REGISTRY", tmp_path / "registry.json")
    monkeypatch.setattr(mod, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(mod, "DATA_DIR", tmp_path)

    def write(rows):
        p = tmp_path / "tw165.csv"
        with p.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["民國年月", "網域", "網站性質", "法律依據", "聲請單位"])
            w.writeheader()
            for r in rows:
                w.writerow({"網站性質": "x", "法律依據": "x", "聲請單位": "x", **r})
        reg = {"datasets": {"tw165": {"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                                      "dev_until": "11510", "holdout_from": "11511"}}}  # fmt: skip
        (tmp_path / "registry.json").write_text(json.dumps(reg), encoding="utf-8")

    mod.write = write
    return mod


DEV = [{"民國年月": "11510", "網域": "shop-abc.example"}, {"民國年月": "11509", "網域": "a.camp-one.example"}]


def test_holdout_refuses_before_data_exists(ho):
    ho.write(DEV)
    with pytest.raises(SystemExit, match="no unused holdout data"):
        ho.evaluate("holdout", False)


def test_holdout_window_is_used_once_and_never_shows_misses(ho, monkeypatch):
    ho.write([*DEV, {"民國年月": "11511", "網域": "paypa1-login.example"}])
    with pytest.raises(SystemExit, match="never shown"):
        ho.evaluate("holdout", True)
    r = ho.evaluate("holdout", False)
    assert r["months"] == ["11511", "11511"] and r["provenance"]["rules_version"]
    # changing the rules does NOT unlock the same window again
    monkeypatch.setattr(ho, "rules_version", lambda: "a-new-version")
    with pytest.raises(SystemExit, match="no unused holdout data"):
        ho.evaluate("holdout", False)
    saved = list((ho.RESULTS).glob("*_tw165_holdout.json"))
    assert len(saved) == 1 and "paypa1" not in saved[0].read_text(encoding="utf-8")  # aggregates only


def test_dev_overlap_and_same_campaign_domains_are_removed_from_holdout(ho):
    ho.write([*DEV,
              {"民國年月": "11511", "網域": "shop-abc.example"},     # exact repeat of a dev domain
              {"民國年月": "11511", "網域": "b.camp-one.example"},   # same registered domain as dev
              {"民國年月": "11512", "網域": "fresh-site.example"}])  # fmt: skip
    r = ho.evaluate("holdout", False)
    assert r["leakage"]["exact_overlap_removed"] == 1
    assert r["leakage"]["same_registered_domain_removed"] == 1
    assert r["positives"]["n"] == 1


def test_holdout_refuses_rules_that_differ_from_the_freeze_and_does_not_spend_the_window(ho):
    ho.write([*DEV, {"民國年月": "11511", "網域": "fresh-site.example"}])
    reg = json.loads(ho.REGISTRY.read_text(encoding="utf-8"))
    reg["holdout_freeze"] = {"rules_version": "frozen-before-publication", "git_tag": "v0.1.0-alpha"}
    ho.REGISTRY.write_text(json.dumps(reg), encoding="utf-8")
    with pytest.raises(SystemExit, match="differ from the frozen version"):
        ho.evaluate("holdout", False)
    after = json.loads(ho.REGISTRY.read_text(encoding="utf-8"))
    assert after.get("holdout_spent_through") is None and not after.get("holdout_runs")
    assert not list(ho.RESULTS.glob("*_tw165_holdout.json")) if ho.RESULTS.exists() else True


def test_runs_are_never_overwritten_and_tampering_is_rejected(ho):
    ho.write(DEV)
    a = ho.evaluate("dev", False)
    import time

    time.sleep(1.1)
    b = ho.evaluate("dev", False)
    assert a["run_id"] != b["run_id"] and len(list(ho.RESULTS.glob("*_tw165_dev.json"))) == 2
    (ho.DATA_DIR / "tw165.csv").write_text("changed", encoding="utf-8")
    with pytest.raises(SystemExit, match="hash"):
        ho.evaluate("dev", False)
