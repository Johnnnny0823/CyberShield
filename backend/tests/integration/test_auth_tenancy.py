"""AC S1: authentication, CSRF, RBAC, tenant isolation (ORM + RLS), audit chain."""

import uuid

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.config import get_settings
from app.main import create_app
from tests.conftest import PASSWORD, add_member, login

ASSET = {"type": "web_app", "name": "官網", "criticality": 3, "exposure": "internet"}


def test_healthz():
    r = TestClient(create_app()).get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_password_stored_as_argon2id(tenant_a, admin_session):
    h = admin_session.execute(text("SELECT password_hash FROM users")).scalar()
    assert h.startswith("$argon2id$")


def test_login_failure_and_rate_limit(tenant_a):
    client = TestClient(create_app())
    limit = get_settings().login_max_failures
    for _ in range(limit):
        assert client.post("/api/auth/login", json={"email": tenant_a["email"], "password": "wrong"}).status_code == 401
    r = client.post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD})
    assert r.status_code == 429


def test_unknown_user_gets_same_error():
    client = TestClient(create_app())
    r = client.post("/api/auth/login", json={"email": "nobody@x.test", "password": "x"})
    assert r.status_code == 401 and r.json()["detail"] == "帳號或密碼錯誤"


def test_session_cookie_is_httponly(tenant_a, admin_engine):
    client = TestClient(create_app())
    r = client.post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD})
    cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("cs_session="))
    assert "HttpOnly" in session_cookie and "SameSite=lax" in session_cookie


def test_csrf_required_for_mutation(tenant_a):
    c = tenant_a["client"]
    token = c.headers.pop("X-CSRF-Token")
    assert c.post("/api/assets", json=ASSET).status_code == 403
    assert c.post("/api/assets", json=ASSET, headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert c.post("/api/assets", json=ASSET, headers={"X-CSRF-Token": token}).status_code == 201


def test_unauthenticated_rejected():
    assert TestClient(create_app()).get("/api/assets").status_code == 401


def test_cross_tenant_asset_access_is_404(tenant_a, tenant_b):
    a = tenant_a["client"].post("/api/assets", json=ASSET).json()
    b = tenant_b["client"]
    assert all(x["id"] != a["id"] for x in b.get("/api/assets").json())
    assert b.get(f"/api/assets/{a['id']}").status_code == 404
    assert b.patch(f"/api/assets/{a['id']}", json={"name": "pwned"}).status_code == 404
    assert b.delete(f"/api/assets/{a['id']}").status_code == 404
    assert tenant_a["client"].get(f"/api/assets/{a['id']}").json()["name"] == "官網"


def test_viewer_cannot_create_and_analyst_cannot_delete(tenant_a, admin_engine):
    add_member(admin_engine, tenant_a["tenant_id"], "viewer", "viewer@alpha.test")
    add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst@alpha.test")
    viewer, analyst = login("viewer@alpha.test"), login("analyst@alpha.test")
    assert viewer.get("/api/assets").status_code == 200
    assert viewer.post("/api/assets", json=ASSET).status_code == 403
    created = analyst.post("/api/assets", json=ASSET)
    assert created.status_code == 201
    assert analyst.delete(f"/api/assets/{created.json()['id']}").status_code == 403
    assert analyst.get("/api/users").status_code == 403


def test_admin_cannot_grant_owner(tenant_a, admin_engine):
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin@alpha.test")
    r = login("admin@alpha.test").post(
        "/api/users",
        json={"email": "x@alpha.test", "display_name": "x", "password": "a-long-password!", "role": "owner"},
    )
    assert r.status_code == 422  # owner is not an allowed role in the schema


def test_logout_invalidates_session(tenant_a):
    c = tenant_a["client"]
    assert c.post("/api/auth/logout").status_code == 200
    stale = TestClient(create_app(), cookies={"cs_session": "x"})
    assert stale.get("/api/assets").status_code == 401
    assert c.get("/api/assets").status_code == 401


def test_audit_log_written_and_chain_valid(tenant_a, admin_session):
    tenant_a["client"].post("/api/assets", json=ASSET)
    actions = (
        admin_session.execute(
            text("SELECT action FROM audit_logs WHERE tenant_id = :t ORDER BY id"), {"t": tenant_a["tenant_id"]}
        )
        .scalars()
        .all()
    )
    assert actions == ["auth.login", "asset.create"]
    from app.audit import verify_chain

    assert verify_chain(admin_session, tenant_a["tenant_id"]) == (True, 2)


def test_audit_log_is_append_only_for_app_role(tenant_a):
    eng = create_engine(get_settings().database_url)
    with eng.connect() as c:
        c.execute(text("SELECT set_config('app.tenant_id', :t, false)"), {"t": str(tenant_a["tenant_id"])})
        try:
            c.execute(text("DELETE FROM audit_logs"))
            raise AssertionError("delete should be denied")
        except Exception as e:  # noqa: BLE001
            assert "permission denied" in str(e)
    eng.dispose()


def test_rls_blocks_raw_sql_cross_tenant(tenant_a, tenant_b):
    """Even bypassing the ORM, the app role cannot see another tenant's rows (defense in depth)."""
    tenant_a["client"].post("/api/assets", json=ASSET)
    eng = create_engine(get_settings().database_url)
    with eng.connect() as c:
        c.execute(text("SELECT set_config('app.tenant_id', :t, false)"), {"t": str(tenant_b["tenant_id"])})
        assert c.execute(text("SELECT count(*) FROM assets")).scalar() == 0
        c.execute(text("SELECT set_config('app.tenant_id', '', false)"))
        assert c.execute(text("SELECT count(*) FROM assets")).scalar() == 0
        c.execute(text("SELECT set_config('app.tenant_id', :t, false)"), {"t": str(tenant_a["tenant_id"])})
        assert c.execute(text("SELECT count(*) FROM assets")).scalar() == 1
        # Inserting a row for another tenant is rejected by WITH CHECK.
        try:
            c.execute(
                text(
                    "INSERT INTO assets (id, tenant_id, type, name, description, criticality, exposure, owner,"
                    " authorized, authorization_scope, workspace_path, data_origin, created_at, updated_at)"
                    " VALUES (:i, :t, 'other', 'x', '', 1, 'unknown', '', false, '', '', 'synthetic', now(), now())"
                ),
                {"i": uuid.uuid4(), "t": tenant_b["tenant_id"]},
            )
            raise AssertionError("insert should be denied")
        except Exception as e:  # noqa: BLE001
            assert "row-level security" in str(e)
    eng.dispose()


def test_switch_tenant_requires_membership(tenant_a, tenant_b):
    r = tenant_a["client"].post("/api/auth/switch-tenant", json={"tenant_id": str(tenant_b["tenant_id"])})
    assert r.status_code == 404


def test_workspace_path_must_be_under_allowed_root(tenant_a, tmp_path):
    r = tenant_a["client"].post("/api/assets", json={**ASSET, "type": "repository", "workspace_path": str(tmp_path)})
    assert r.status_code == 422
