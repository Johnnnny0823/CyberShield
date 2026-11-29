"""docs/EVALUATION_PROTOCOL.md: the temporal holdout is evaluated once per rules version, aggregates only."""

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
                w.writerow({"法律依據": "x", "聲請單位": "x", **r})
        reg = {"datasets": {"tw165": {"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                                      "dev_until": "11510", "holdout_from": "11511"}}, "holdout_runs": []}  # fmt: skip
        (tmp_path / "registry.json").write_text(json.dumps(reg), encoding="utf-8")

    mod.write = write
    return mod


def test_holdout_refuses_before_data_exists(ho):
    ho.write([{"民國年月": "11510", "網域": "a.example", "網站性質": "x"}])
    with pytest.raises(SystemExit, match="no holdout data yet"):
        ho.evaluate("holdout", False)


def test_holdout_runs_once_per_rules_version_and_never_shows_misses(ho):
    ho.write([{"民國年月": "11512", "網域": "paypa1-login.example", "網站性質": "釣魚網站"}])
    with pytest.raises(SystemExit, match="never shown"):
        ho.evaluate("holdout", True)
    ho.evaluate("holdout", False)
    with pytest.raises(SystemExit, match="already evaluated"):
        ho.evaluate("holdout", False)
    out = json.loads((ho.RESULTS / "external_tw165_holdout.json").read_text(encoding="utf-8"))
    assert "paypa1" not in json.dumps(out)  # aggregates only, no domains


def test_tampered_dataset_is_rejected(ho):
    ho.write([{"民國年月": "11510", "網域": "a.example", "網站性質": "x"}])
    (ho.DATA_DIR / "tw165.csv").write_text("changed", encoding="utf-8")
    with pytest.raises(SystemExit, match="hash"):
        ho.evaluate("dev", False)
