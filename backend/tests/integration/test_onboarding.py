"""Onboarding without a terminal: first-run web setup and extension pairing codes (PRODUCT_USABILITY_REVIEW §9)."""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from app.main import create_app
from app.models import DevicePairingCode, now
from tests.conftest import add_member, login

CODE = "QW7E-RT9Y-UP3A-SD4F"
GOOD = "我們公司的第一個管理者帳號密碼"
EVENT = {"module": "scamlens", "site": "example.test", "findings": [{"rule_id": "PAGE-BRAND-LOGIN"}]}


def anon() -> TestClient:
    return TestClient(create_app())


@pytest.fixture
def setup_code(monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "setup_code", CODE)


def test_first_run_setup_creates_owner_once(setup_code):
    c = anon()
    assert c.get("/api/setup/status").json() == {"setup_needed": True, "web_setup_enabled": True}
    body = {
        "code": "wrong-code-123",
        "company": "小明工作室",
        "email": "boss@shop.test",
        "display_name": "老闆",
        "password": GOOD,
    }
    assert c.post("/api/setup", json=body).status_code == 403
    assert c.post("/api/setup", json={**body, "code": CODE, "password": "short"}).status_code == 422
    assert c.post("/api/setup", json={**body, "code": CODE.lower().replace("-", " ")}).status_code == 201
    me = login("boss@shop.test", GOOD).get("/api/auth/me").json()
    assert me["role"] == "owner" and me["tenant"]["name"] == "小明工作室"
    assert me["tenant"]["data_origin"] == "authorized_real"
    # closed for good once a user exists
    assert c.get("/api/setup/status").json()["setup_needed"] is False
    assert c.post("/api/setup", json={**body, "code": CODE, "email": "x@y.test"}).status_code == 409


def test_setup_disabled_without_code_and_throttled(monkeypatch):
    c = anon()
    assert c.get("/api/setup/status").json()["web_setup_enabled"] is False
    body = {"code": "whatever-123", "company": "x", "email": "a@b.test", "display_name": "x", "password": GOOD}
    assert c.post("/api/setup", json=body).status_code == 404
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "setup_code", CODE)
    codes = [c.post("/api/setup", json=body).status_code for _ in range(11)]
    assert codes[:10] == [403] * 10 and codes[10] == 429


def test_extension_pairing_code_exchanges_once_for_write_only_token(tenant_a, admin_engine):
    add_member(admin_engine, tenant_a["tenant_id"], "analyst", "a@alpha.test")
    assert login("a@alpha.test").post("/api/device-tokens/pairing-code", json={"name": "x"}).status_code == 403
    r = tenant_a["client"].post("/api/device-tokens/pairing-code", json={"name": "小美的筆電", "days": 30}).json()
    assert len(r["code"]) == 9 and r["minutes"] == 10
    ext = anon()
    paired = ext.post(
        "/api/browser/pair", json={"code": r["code"].lower()}, headers={"Origin": "chrome-extension://abc"}
    )
    assert paired.status_code == 201 and paired.headers["access-control-allow-origin"] == "chrome-extension://abc"
    token = paired.json()["token"]
    assert token.startswith("csdt_") and paired.json()["company"] == "Alpha Co"
    assert ext.post("/api/browser/pair", json={"code": r["code"]}).status_code == 401  # single use
    # the token can only write events
    assert ext.post("/api/browser/events", json=EVENT, headers={"Authorization": f"Bearer {token}"}).status_code == 201
    assert ext.get("/api/findings", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    names = [t["name"] for t in tenant_a["client"].get("/api/device-tokens").json()]
    assert "小美的筆電" in names


def test_expired_pairing_code_and_throttle(tenant_a, admin_session):
    code = tenant_a["client"].post("/api/device-tokens/pairing-code", json={"name": "x"}).json()["code"]
    admin_session.execute(
        update(DevicePairingCode).values(expires_at=now() - timedelta(hours=1))
    )  # margin: DB clock may lag the host
    admin_session.commit()
    ext = anon()
    assert ext.post("/api/browser/pair", json={"code": code}).status_code == 401
    statuses = [ext.post("/api/browser/pair", json={"code": "ABCD-EFGH"}).status_code for _ in range(10)]
    assert statuses[-1] == 429
