"""ADR-031: weekly refresh of the Taiwan incident timeline snapshot (no network: HTML is injected)."""

import datetime as dt
import json

import pytest

from app import kb_refresh

pytestmark = pytest.mark.nodb

EV = {
    "date": "2026-11-20",
    "org": "某公司（系統遭勒索軟體加密）",
    "cat": "勒索",
    "kind": "攻擊",
    "ver": "當事方已證實",
    "ind": "傳統製造",
    "ai": False,
    "intl": False,
    "news": [{"d": "2026-11-20", "t": "標題", "s": "媒體", "u": "https://example.com/a"}],
}


def page(events, updated="2026-11-28"):
    data = {"updated": updated, "events": events, "acs": [], "rules": [], "key": []}
    return f'<html><script type="application/json" id="data">{json.dumps(data, ensure_ascii=False)}</script></html>'


def snapshot(tmp_path, events, retrieved_at):
    p = tmp_path / "snap.json"
    p.write_text(json.dumps({"_meta": {"retrieved_at": retrieved_at}, "events": events}, ensure_ascii=False), "utf-8")
    return p


def test_refresh_writes_validated_snapshot_and_reports_diff(tmp_path):
    p = snapshot(tmp_path, [EV], "2026-01-01")
    new = dict(EV, date="2026-11-27", org="另一公司（資料外洩）", cat="資料外洩")
    r = kb_refresh.refresh(path=p, html=page([EV, new]))
    assert r["written"] and (r["added"], r["removed"], r["changed"]) == (1, 0, 0)
    assert r["newest_added"] == ["2026-11-27"]
    out = json.loads(p.read_text("utf-8"))
    assert len(out["events"]) == 2 and out["_meta"]["retrieved_at"] == dt.date.today().isoformat()
    assert out["_meta"]["sha256_page_data"] == r["sha256_page_data"]


def test_refresh_refuses_within_minimum_interval(tmp_path, monkeypatch):
    p = snapshot(tmp_path, [EV], dt.date.today().isoformat())
    monkeypatch.setattr(kb_refresh.httpx, "get", lambda *a, **k: pytest.fail("must not fetch"))
    with pytest.raises(kb_refresh.RefreshRefused):
        kb_refresh.refresh(path=p)


def test_refresh_rejects_bad_data_without_touching_snapshot(tmp_path):
    p = snapshot(tmp_path, [EV], "2026-01-01")
    before = p.read_text("utf-8")
    bad = dict(EV, news=[{"d": "x", "t": "x", "s": "x", "u": "javascript:alert(1)"}])
    with pytest.raises(ValueError):
        kb_refresh.refresh(path=p, html=page([bad]))
    with pytest.raises(ValueError):
        kb_refresh.refresh(path=p, html=page([dict(EV, cat="未知類別")]))
    with pytest.raises(ValueError, match="layout changed"):
        kb_refresh.refresh(path=p, html="<html>no data</html>")
    assert p.read_text("utf-8") == before
    assert not list(tmp_path.glob("*.tmp"))


def test_dry_run_and_unchanged_page_do_not_write(tmp_path):
    p = snapshot(tmp_path, [EV], "2026-01-01")
    before = p.read_text("utf-8")
    assert kb_refresh.refresh(path=p, html=page([EV]), dry_run=True)["written"] is False
    assert p.read_text("utf-8") == before


def _job():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "job", kb_refresh.incidents.REPO_ROOT / "backend/scripts/incident_refresh_job.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_weekly_job_imports_even_when_refresh_is_refused_or_fails():
    job = _job()
    calls = []

    def refused():
        raise kb_refresh.RefreshRefused("last fetch was 1 day(s) ago")

    def boom():
        raise ConnectionError("offline")

    r = job.run(refresh=refused, import_kb=lambda: calls.append(1) or {"incidents": 1}, refresh_intel=lambda: {})
    assert r["ok"] and "refused" in r["refresh"] and calls == [1]
    r = job.run(refresh=boom, import_kb=lambda: calls.append(1) or {"incidents": 1}, refresh_intel=lambda: {})
    assert not r["ok"] and "offline" in r["refresh"]["error"] and calls == [1, 1]


def test_weekly_job_reports_database_failure():
    def db_down():
        raise OSError("connection refused")

    r = _job().run(refresh=lambda: {"written": False}, import_kb=db_down, refresh_intel=lambda: {})
    assert not r["ok"] and "connection refused" in r["import"]["error"]
