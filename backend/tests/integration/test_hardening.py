"""Usability & hardening phase, slice 1: K4 insecure config, K6 external anchoring, RLS coverage."""

import pytest
from sqlalchemy import select, text

from app.audit import _canonical, anchor, verify_anchor
from app.config import Settings, insecure_settings
from app.models import AuditLog
from app.security import sha256_hex

ASSET = {"name": "x", "type": "repository", "criticality": 2, "exposure": "internal"}

# Tables that carry tenant_id but are deliberately NOT under RLS, with the reason (reviewed 2026-11-29).
RLS_EXEMPT = {
    "auth_sessions": "looked up by session token before any tenant is known; never returned to clients",
    "memberships": "login and tenant switching must find a user's companies before a tenant is bound",
    "mfa_challenges": "second login step happens before a tenant is bound; short-lived, attempt-limited",
    "federation_submissions": "only secret shares (random to any single party); read by the round coordinator",
}


def test_every_tenant_table_has_rls_or_a_documented_exemption(admin_session):
    rows = admin_session.execute(
        text(
            "SELECT c.relname, c.relrowsecurity FROM pg_class c JOIN information_schema.columns k "
            "ON k.table_name = c.relname AND k.column_name = 'tenant_id' AND k.table_schema = 'public' "
            "WHERE c.relkind = 'r'"
        )
    ).all()
    missing = [name for name, rls in rows if not rls and name not in RLS_EXEMPT]
    assert not missing, f"tenant tables without RLS: {missing}"
    assert {n for n, _ in rows} >= set(RLS_EXEMPT)  # exemptions refer to real tables


@pytest.mark.nodb
def test_placeholder_secrets_are_refused():
    s = Settings(database_url="postgresql+psycopg://cs_app:change-me-app@db/cybershield", mfa_encryption_key="")
    assert any("change-me" in p for p in insecure_settings(s))
    assert any("32 random bytes" in p for p in insecure_settings(Settings(mfa_encryption_key="short")))
    ok = Settings(database_url="postgresql+psycopg://cs_app:Zq8vR2@db/cybershield", mfa_encryption_key="")
    assert insecure_settings(ok) == []


def test_app_refuses_to_start_with_placeholder(monkeypatch):
    from app.config import get_settings
    from app.main import create_app

    monkeypatch.setattr(get_settings(), "federation_node_tokens", "a:change-me-1")
    with pytest.raises(RuntimeError, match="change-me"):
        create_app()


def _rewrite_chain(db, tenant_id, new_action="asset.create.rewritten"):
    """Simulate a database administrator who edits a record and recomputes every hash."""
    rows = db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(AuditLog.id)).all()
    rows[0].action = new_action
    prev = ""
    for r in rows:
        r.prev_hash = prev
        r.entry_hash = sha256_hex(_canonical(r))
        prev = r.entry_hash
    db.commit()


def test_external_anchor_detects_full_chain_rewrite(tenant_a, admin_session):
    c = tenant_a["client"]
    c.post("/api/assets", json=ASSET)
    a = anchor(admin_session, tenant_a["tenant_id"])
    assert a["chain_valid"] and a["entries"] >= 2
    assert verify_anchor(admin_session, a)[0]
    c.post("/api/assets", json={**ASSET, "name": "y"})  # later entries are fine
    ok, msg = verify_anchor(admin_session, a)
    assert ok and "新增" in msg
    head = c.get("/api/audit-logs").json()["chain"]
    assert len(head["head_hash"]) == 64 and head["valid"]
    _rewrite_chain(admin_session, tenant_a["tenant_id"])
    # the in-database check cannot see a consistent rewrite ...
    assert c.get("/api/audit-logs").json()["chain"]["valid"] is True
    # ... the external anchor can
    ok, msg = verify_anchor(admin_session, a)
    assert not ok and "重算" in msg


def test_external_anchor_detects_deleted_records(tenant_a, admin_session):
    tenant_a["client"].post("/api/assets", json=ASSET)
    a = anchor(admin_session, tenant_a["tenant_id"])
    admin_session.execute(text("DELETE FROM audit_logs WHERE id = :i"), {"i": a["last_id"]})
    admin_session.commit()
    ok, msg = verify_anchor(admin_session, a)
    assert not ok and "不存在" in msg


def test_anchor_cli_round_trip(tenant_a, admin_session, tmp_path):
    import os
    import subprocess
    import sys

    from tests.conftest import BACKEND

    tenant_a["client"].post("/api/assets", json=ASSET)
    f = tmp_path / "anchors.jsonl"
    run = lambda *a: subprocess.run(  # noqa: E731
        [sys.executable, "-m", "app.cli", *a],
        cwd=BACKEND,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert run("audit-anchor", "--out", str(f)).returncode == 0
    assert run("audit-verify", "--anchors", str(f)).returncode == 0
    _rewrite_chain(admin_session, tenant_a["tenant_id"])
    r = run("audit-verify", "--anchors", str(f))
    assert r.returncode == 1 and "FAIL" in r.stdout
