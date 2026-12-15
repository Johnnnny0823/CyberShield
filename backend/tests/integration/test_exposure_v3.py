"""GOAL V3 regressions: closed-port semantics in every surface, IPv6 coverage, traceable re-authorization."""

from tests.conftest import add_member, login
from tests.integration.test_exposure_import import _authorized, _import
from tests.unit.test_exposure_parsers import extraports, host, nmap, port


def _v6(addr: str, ports: str) -> str:
    return (
        f'<host><status state="up"/><address addr="{addr}" addrtype="ipv6"/><hostnames/><ports>{ports}</ports></host>'
    )


def test_filtered_rescan_is_undetermined_with_reason(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    first = nmap(host("203.0.113.2", port(3389, "ms-wbt-server")), start=2000000000)
    rdp = _import(c, a["id"], first).json()["findings"][0]["id"]
    assert c.post(f"/api/findings/{rdp}/task", json={}).status_code in (200, 201)
    # -Pn against an offline host: "up", every port filtered. Must not verify anything.
    offline = host("203.0.113.2", extraports("filtered", 1003, "no-response", "1-1000,3389,5000-5001"))
    _import(c, a["id"], nmap(offline, start=2000000100))
    assert c.get(f"/api/findings/{rdp}").json()["status"] == "open"
    rep = c.get(f"/api/assets/{a['id']}/exposure-report").json()
    item = next(i for i in rep["sections"]["undetermined"] if i["id"] == rdp)
    assert "closed" in item["state_reason"]
    assert rep["summary"]["fixed_now"] == 0
    assert any("closed" in line and "不代表底層弱點已修補" in line for line in rep["limitations"])
    task = c.get(f"/api/findings/{rdp}/task").json()
    assert "closed" in task["verification_hint"] and task["status"] != "verified"


def test_ipv6_exposure_can_be_verified_only_when_closed(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c, scope="公司 IPv6 網段 2001:db8:10::/64")
    first = _import(c, a["id"], nmap(_v6("2001:db8:10::5", port(22, "ssh")), services="22", start=1999999900))
    assert first.status_code == 201, first.text
    fid = first.json()["findings"][0]["id"]
    _import(c, a["id"], nmap(_v6("2001:db8:10::5", port(22, state="filtered")), services="22", start=2000000000))
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"
    _import(c, a["id"], nmap(_v6("2001:db8:10::5", port(22, state="closed")), services="22", start=2000000100))
    f = c.get(f"/api/findings/{fid}").json()
    assert f["status"] == "remediated"
    assert any("回報此連接埠為 closed" in e["excerpt"] for e in f["evidence"])


def test_scope_preview_and_reauthorization_are_traceable(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c, scope="本公司自有程式碼，僅本地靜態掃描")
    assert c.get(f"/api/assets/{a['id']}").json()["authorization_targets"] == ""
    p = c.post("/api/assets/scope-preview", json={"scope": "對外 IP 203.0.113.0/29、erp.example.test"}).json()
    assert p == {"targets": "203.0.113.0/29、erp.example.test", "empty": False}
    assert c.post("/api/assets/scope-preview", json={"scope": "自有程式碼"}).json()["empty"] is True
    r = c.post(f"/api/assets/{a['id']}/authorize", json={"scope": "對外 IP 203.0.113.0/29", "attest": True})
    assert r.status_code == 200 and r.json()["authorization_targets"] == "203.0.113.0/29"
    logs = c.get("/api/audit-logs", params={"action": "asset.reauthorize"}).json()
    assert logs["chain"]["valid"]
    (entry,) = logs["entries"]
    assert entry["details"]["previous_scope"] == "本公司自有程式碼，僅本地靜態掃描"
    # importing now works where it used to dead-end with 422
    assert _import(c, a["id"], nmap(host("203.0.113.2", port(3389, "ms-wbt-server")))).status_code == 201


def test_scope_preview_and_authorize_require_admin(tenant_a, admin_engine):
    a = _authorized(tenant_a["client"])
    add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst-v3@alpha.test")
    analyst = login("analyst-v3@alpha.test")
    assert analyst.post("/api/assets/scope-preview", json={"scope": "203.0.113.0/29"}).status_code == 403
    r = analyst.post(f"/api/assets/{a['id']}/authorize", json={"scope": "198.51.100.0/24", "attest": True})
    assert r.status_code == 403
