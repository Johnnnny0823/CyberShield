"""M2: device tokens and browser event intake (ADR-025)."""

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.main import create_app
from tests.conftest import add_member, login

EVENT = {
    "module": "scamlens",
    "site": "secure-login-microsoft.example",
    "findings": [{"rule_id": "INTEL-DOMAIN-MATCH"}, {"rule_id": "PAGE-BRAND-LOGIN", "detail": "brand=Microsoft"}],
    "client_version": "0.1.0",
}


def _token(client, days=30):
    r = client.post("/api/device-tokens", json={"name": "筆電 Chrome", "days": days})
    assert r.status_code == 201, r.text
    return r.json()


def _post(token, body=EVENT):
    return TestClient(create_app()).post("/api/browser/events", json=body, headers={"Authorization": f"Bearer {token}"})


def test_token_shown_once_and_stored_hashed(tenant_a, admin_session):
    t = _token(tenant_a["client"])
    assert t["token"].startswith("csdt_") and t["scopes"] == ["browser:report"]
    stored = admin_session.execute(text("SELECT token_hash FROM device_tokens")).scalar()
    assert t["token"] not in stored and len(stored) == 64
    listed = tenant_a["client"].get("/api/device-tokens").json()
    assert "token" not in listed[0] and "token_hash" not in listed[0]


def test_event_creates_needs_confirmation_findings_with_server_side_severity(tenant_a):
    t = _token(tenant_a["client"])
    r = _post(t["token"])
    assert r.status_code == 201, r.text
    a = tenant_a["client"].get(f"/api/analyses/{r.json()['analysis_id']}").json()
    by_rule = {f["rule_id"]: f for f in a["findings"]}
    assert by_rule["INTEL-DOMAIN-MATCH"]["severity"] == "high"
    assert all(f["status"] == "needs_confirmation" for f in a["findings"])
    assert all(f["source_module"] == "browser" for f in a["findings"])


def test_token_is_write_only(tenant_a):
    t = _token(tenant_a["client"])
    c = TestClient(create_app(), headers={"Authorization": f"Bearer {t['token']}"})
    for path in ("/api/findings", "/api/assets", "/api/dashboard", "/api/device-tokens"):
        assert c.get(path).status_code == 401


def test_revoked_and_invalid_tokens_rejected(tenant_a):
    t = _token(tenant_a["client"])
    assert tenant_a["client"].delete(f"/api/device-tokens/{t['id']}").status_code == 204
    assert _post(t["token"]).status_code == 401
    assert _post("csdt_" + "x" * 43).status_code == 401
    assert _post("not-a-token").status_code == 401


def test_expired_token_rejected(tenant_a, admin_session):
    t = _token(tenant_a["client"])
    admin_session.execute(text("UPDATE device_tokens SET expires_at = now() - interval '1 minute'"))
    admin_session.commit()
    assert _post(t["token"]).status_code == 401


def test_payload_cannot_carry_content_or_unknown_rules(tenant_a):
    t = _token(tenant_a["client"])["token"]
    assert _post(t, {**EVENT, "page_text": "secret body"}).status_code == 422  # extra field forbidden
    assert _post(t, {**EVENT, "site": "https://evil.example/path?q=1"}).status_code == 422  # full URL refused
    assert _post(t, {**EVENT, "findings": [{"rule_id": "SKILL-REMOTE-EXEC"}]}).status_code == 422
    assert _post(t, {**EVENT, "module": "privacy_shield"}).status_code == 422  # rule/module mismatch
    assert _post(t, {**EVENT, "findings": [{"rule_id": "URL-NO-TLS", "detail": "x" * 201}]}).status_code == 422


def test_privacy_event_stores_only_counts(tenant_a, admin_session):
    t = _token(tenant_a["client"])["token"]
    body = {
        "module": "privacy_shield",
        "site": "chatgpt.com",
        "findings": [{"rule_id": "PRIV-SECRET"}],
        "counts": {"github_token": 1, "tw_national_id": 2},
    }
    assert _post(t, body).status_code == 201
    ev = admin_session.execute(text("SELECT redacted_excerpt, detail FROM evidence")).first()
    assert "github_token×1" in ev[0] and "tw_national_id×2" in ev[1]


def test_token_cannot_write_into_another_tenant(tenant_a, tenant_b):
    t = _token(tenant_a["client"])["token"]
    _post(t)
    assert tenant_b["client"].get("/api/findings", params={"status": ""}).json() == []


def test_only_admin_manages_tokens(tenant_a, admin_engine):
    add_member(admin_engine, tenant_a["tenant_id"], "analyst", "an@alpha.test")
    analyst = login("an@alpha.test")
    assert analyst.post("/api/device-tokens", json={"name": "x"}).status_code == 403
    assert analyst.get("/api/device-tokens").status_code == 403


def test_rate_limit(tenant_a, monkeypatch):
    from app.routers import browser

    monkeypatch.setattr(browser, "MAX_REPORTS_PER_HOUR", 2)
    t = _token(tenant_a["client"])["token"]
    assert _post(t).status_code == 201
    assert _post(t).status_code == 201
    assert _post(t).status_code == 429


def test_cors_only_for_browser_events_and_only_extension_origins(tenant_a):
    c = TestClient(create_app())
    ext = {"Origin": "chrome-extension://abcdefghijklmnop", "Access-Control-Request-Method": "POST"}
    pre = c.options("/api/browser/events", headers=ext)
    assert pre.status_code == 204 and pre.headers["access-control-allow-origin"] == ext["Origin"]
    assert "credentials" not in str(pre.headers).lower()  # no cookies are ever allowed cross-origin
    web = c.options("/api/browser/events", headers={**ext, "Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in web.headers
    other = c.options("/api/findings", headers=ext)
    assert "access-control-allow-origin" not in other.headers
    t = _token(tenant_a["client"])["token"]
    r = c.post("/api/browser/events", json=EVENT, headers={"Authorization": f"Bearer {t}", "Origin": ext["Origin"]})
    assert r.status_code == 201 and r.headers["access-control-allow-origin"] == ext["Origin"]
