"""ADR-040: the extension downloads the public 165 bundle with a device token; no tenant data, ETag, integrity hash."""

import hashlib

from fastapi.testclient import TestClient

from app.intel_feeds import import_tw165
from app.main import create_app
from tests.integration.test_intel_feeds import CSV

KEYS = {
    "feed",
    "title",
    "source_url",
    "license",
    "retrieved_at",
    "latest_period",
    "max_age_days",
    "count",
    "sha256",
    "domains",
}


def _token(client):
    code = client.post("/api/device-tokens/pairing-code", json={"name": "pc"}).json()["code"]
    return TestClient(create_app()).post("/api/browser/pair", json={"code": code}).json()["token"]


def test_bundle_requires_device_token_and_contains_only_public_feed(tenant_a, admin_session):
    ext = TestClient(create_app())
    token = _token(tenant_a["client"])
    h = {"Authorization": f"Bearer {token}", "Origin": "chrome-extension://abc"}
    assert ext.get("/api/browser/intel-bundle").status_code == 401
    assert ext.get("/api/browser/intel-bundle", headers=h).status_code == 404  # not imported yet
    import_tw165(admin_session, CSV)
    admin_session.commit()
    r = ext.get("/api/browser/intel-bundle", headers=h)
    assert r.status_code == 200 and r.headers["access-control-allow-origin"] == "chrome-extension://abc"
    b = r.json()
    assert b["domains"] == ["fake-invest-tw.example", "shop-discount.example"] and b["count"] == 2
    assert b["sha256"] == hashlib.sha256("\n".join(b["domains"]).encode()).hexdigest()
    assert set(b) == KEYS
    # unchanged bundle -> 304, nothing re-downloaded
    again = ext.get("/api/browser/intel-bundle", headers={**h, "If-None-Match": r.headers["etag"]})
    assert again.status_code == 304 and again.content == b""


def test_revoked_token_cannot_download(tenant_a, admin_session):
    import_tw165(admin_session, CSV)
    admin_session.commit()
    token = _token(tenant_a["client"])
    tid = tenant_a["client"].get("/api/device-tokens").json()[0]["id"]
    tenant_a["client"].delete(f"/api/device-tokens/{tid}")
    r = TestClient(create_app()).get("/api/browser/intel-bundle", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401
