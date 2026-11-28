"""SELF_SECURITY_AUDIT regression tests (phase 2, M1)."""

import threading

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config import get_settings
from app.main import create_app
from tests.conftest import PASSWORD, login, make_user

PHISH = "【微軟】您的帳號異常，請立即點擊 https://secure-login-microsoft.example/verify 輸入密碼"


def test_password_spraying_from_one_address_is_throttled(admin_engine, monkeypatch):
    """Many accounts, one wrong password each, same client: per-IP limit must kick in (was per-account only)."""
    monkeypatch.setattr(get_settings(), "login_ip_max_failures", 5)
    _, _, victim = make_user(admin_engine, "Victim Co")
    client = TestClient(create_app())
    for i in range(5):
        r = client.post("/api/auth/login", json={"email": f"user{i}@spray.test", "password": "Winter2026!"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"email": victim, "password": PASSWORD})
    assert r.status_code == 429


def test_audit_chain_stays_linear_under_concurrent_writes(admin_engine, admin_session):
    from app import audit
    from app.db import bind_tenant, new_session

    tid, uid, _ = make_user(admin_engine, "Concurrent Co")
    errors = []

    def writer(n):
        try:
            for i in range(10):
                db = new_session()
                bind_tenant(db, tid)
                audit.record(db, f"test.concurrent.{n}.{i}", tenant_id=tid, actor_user_id=uid)
                db.commit()
                db.close()
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    ok, checked = audit.verify_chain(admin_session, tid)
    assert ok and checked == 40
    prevs = (
        admin_session.execute(text("SELECT prev_hash FROM audit_logs WHERE tenant_id=:t"), {"t": tid}).scalars().all()
    )
    assert len(prevs) == len(set(prevs))  # no two entries share a parent => no fork


def test_federation_round_from_ui_does_not_modify_other_tenants(admin_engine, admin_session):
    ids, clients = [], []
    for name in ("聯防甲", "聯防乙", "聯防丙"):
        tid, _, email = make_user(admin_engine, name, data_origin="synthetic")
        admin_session.execute(text("UPDATE tenants SET federation_opt_in=true WHERE id=:t"), {"t": tid})
        admin_session.commit()
        c = login(email)
        c.post("/api/analyses/message", json={"text": PHISH, "data_origin": "synthetic"})
        ids.append(tid)
        clients.append(c)
    r = clients[0].post("/api/federation/rounds", json={"k_min": 3})
    assert r.status_code == 201 and r.json()["status"] == "published"
    flagged = dict(
        admin_session.execute(
            text("SELECT tenant_id, count(*) FILTER (WHERE federation_flag) FROM findings GROUP BY tenant_id")
        ).all()
    )
    assert flagged[ids[0]] > 0
    assert flagged[ids[1]] == 0 and flagged[ids[2]] == 0
