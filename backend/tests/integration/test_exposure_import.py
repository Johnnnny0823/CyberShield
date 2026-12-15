"""ADR-045: exposure report import — authorization scope, coverage-aware verification, regression."""

from tests.conftest import login
from tests.integration.test_analysis_flow import _asset
from tests.unit.test_exposure_parsers import TW_TABLE, extraports, host, nmap, port

SCOPE_TEXT = "203.0.113.0/29、erp.example.test"


def _authorized(c, scope=SCOPE_TEXT):
    a = _asset(c, type="server", name="公司對外網路")
    assert c.post(f"/api/assets/{a['id']}/authorize", json={"scope": scope, "attest": True}).status_code == 200
    return a


def _import(c, asset_id, data, fmt="nmap_xml", **extra):
    return c.post(
        "/api/analyses/exposure-import",
        data={"asset_id": asset_id, "report_format": fmt, **extra},
        files={"file": ("r", data)},
    )


def test_import_requires_authorization_and_parsable_scope(tenant_a):
    c = tenant_a["client"]
    a = _asset(c, type="server", name="未授權")
    assert _import(c, a["id"], nmap("")).status_code == 403
    c.post(f"/api/assets/{a['id']}/authorize", json={"scope": "我們自己的設備", "attest": True})
    r = _import(c, a["id"], nmap(""))
    assert r.status_code == 422 and "授權範圍" in r.json()["detail"]


def test_nmap_import_drops_out_of_scope_hosts_and_audits(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    data = nmap(host("203.0.113.2", port(3389, "ms-wbt-server")) + host("198.51.100.7", port(445, "microsoft-ds")))
    r = _import(c, a["id"], data)
    assert r.status_code == 201, r.text
    body = r.json()
    assert [f["rule_id"] for f in body["findings"]] == ["EXPOSED-RDP"]
    assert body["input_meta"]["out_of_scope_count"] == 1
    logs = c.get("/api/audit-logs", params={"action": "analysis.exposure_import"}).json()
    assert logs["chain"]["valid"] and len(logs["entries"]) == 1


def test_reimport_verifies_fix_only_where_covered(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    # every report carries nmap's scan start time: closed ports only count when the order is known (V3.1 IR-03)
    before = nmap(host("203.0.113.2", port(3389, "ms-wbt-server") + port(8080, "http-proxy")), start=2000000000)
    fs = {f["rule_id"]: f["id"] for f in _import(c, a["id"], before).json()["findings"]}
    rdp, web = fs["EXPOSED-RDP"], fs["EXPOSED-HTTP"]
    t = c.post(f"/api/findings/{rdp}/task", json={}).json()
    assert t["verification_method"] == "rescan" and "匯入同一工具" in t["steps"][-1]["text"]
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "關閉 RDP 轉送，改用 VPN"})

    # a narrower scan (only 22,80) must not "verify" anything it did not look at
    _import(c, a["id"], nmap(host("203.0.113.2", ""), services="22,80", start=2000000100))
    assert c.get(f"/api/findings/{rdp}").json()["status"] == "open"
    assert c.get(f"/api/findings/{rdp}/task").json()["status"] == "fix_submitted"

    # full rescan: RDP gone (refused, as nmap reports the unlisted ports), 8080 still there
    _import(
        c,
        a["id"],
        nmap(
            host("203.0.113.2", port(8080, "http-proxy") + extraports("closed", 65534)),
            services="1-65535",
            start=2000000200,
        ),
    )
    assert c.get(f"/api/findings/{rdp}").json()["status"] == "remediated"
    assert c.get(f"/api/findings/{rdp}/task").json()["status"] == "verified"
    assert c.get(f"/api/findings/{web}").json()["status"] == "open"
    ev = c.get(f"/api/findings/{rdp}").json()["evidence"]
    assert any("回報此連接埠為 closed" in e["excerpt"] for e in ev)

    # RDP reappears later: the same finding reopens, no duplicate
    again = nmap(host("203.0.113.2", port(3389, "ms-wbt-server")), services="1-65535", start=2000000300)
    r = _import(c, a["id"], again).json()
    assert [f["id"] for f in r["findings"]] == [rdp]
    assert c.get(f"/api/findings/{rdp}").json()["status"] == "open"


def test_vendor_retest_absence_is_pending_not_fixed(tenant_a):
    """ADR-045 review: a list that stops listing an item does not prove the check ran."""
    c = tenant_a["client"]
    a = _authorized(c)
    first = _import(c, a["id"], TW_TABLE.encode(), fmt="vuln_table", source_tool="某資安廠商").json()["findings"]
    assert len(first) == 3  # 198.51.100.9 is outside the scope; the info row is skipped
    retest = "弱點名稱,IP/URL,風險等級\n"
    hosts = "erp.example.test 203.0.113.2 203.0.113.4"
    # a DIFFERENT source records nothing on these findings
    _import(c, a["id"], retest.encode(), fmt="vuln_table", source_tool="另一家廠商", covered_hosts=hosts)
    for f in first:
        assert not any(
            e["source_type"] == "rescan_absent" for e in c.get(f"/api/findings/{f['id']}").json()["evidence"]
        )
    # same source, empty list, hosts declared as covered → recorded as absent, still open, task needs a person
    _import(c, a["id"], retest.encode(), fmt="vuln_table", source_tool="某資安廠商", covered_hosts=hosts)
    for f in first:
        got = c.get(f"/api/findings/{f['id']}").json()
        assert got["status"] == "open"
        assert any(e["source_type"] == "rescan_absent" for e in got["evidence"])
    task = c.post(f"/api/findings/{first[0]['id']}/task", json={}).json()
    assert task["verification_method"] == "second_person"
    rep = c.get(f"/api/assets/{a['id']}/exposure-report").json()
    assert rep["summary"]["pending"] == 3 and rep["summary"]["verified_fixed"] == 0


def test_vuln_table_requires_source_and_is_tenant_isolated(tenant_a, tenant_b):
    c = tenant_a["client"]
    a = _authorized(c)
    assert _import(c, a["id"], TW_TABLE.encode(), fmt="vuln_table").status_code == 422
    assert _import(tenant_b["client"], a["id"], nmap(""), source_tool="x").status_code == 404


def test_viewer_cannot_import(tenant_a, admin_engine):
    from tests.conftest import add_member

    c = tenant_a["client"]
    a = _authorized(c)
    add_member(admin_engine, tenant_a["tenant_id"], "viewer", "viewer@alpha.test")
    assert _import(login("viewer@alpha.test"), a["id"], nmap("")).status_code == 403


def test_before_after_report_with_vendor_list(tenant_a, admin_engine):
    from tests.conftest import add_member

    c = tenant_a["client"]
    a = _authorized(c, scope="203.0.113.0/29 10.0.0.0/24")
    before = nmap(
        host("203.0.113.2", port(3389, "ms-wbt-server") + port(445, "microsoft-ds") + port(22, "ssh"))
        + host("10.0.0.5", port(5000)),
        start=2000000000,
    )
    fs = {f["rule_id"]: f["id"] for f in _import(c, a["id"], before).json()["findings"]}
    rdp_t = c.post(
        f"/api/findings/{fs['EXPOSED-RDP']}/task",
        json={"external_owner": "某某資訊有限公司", "external_contact": "service@vendor.test"},
    ).json()
    assert rdp_t["external_owner"] == "某某資訊有限公司"
    ssh_t = c.post(f"/api/findings/{fs['EXPOSED-SSH']}/task", json={}).json()
    c.post(
        f"/api/tasks/{ssh_t['id']}/accept-risk",
        json={"reason": "僅允許公司 VPN 來源，已設金鑰登入", "until": "2027-06-30"},
    )
    nas_t = c.post(f"/api/findings/{fs['EXPOSED-NAS']}/task", json={}).json()
    c.post(f"/api/tasks/{nas_t['id']}/false-positive", json={"reason": "5000 埠是內部測試網頁，非 NAS 管理介面"})

    after = nmap(
        host(
            "203.0.113.2",
            port(3389, "ms-wbt-server") + port(22, "ssh") + port(23, "telnet") + extraports("closed", 65532),
        )
        + host("10.0.0.5", ""),
        services="1-65535",
        start=2000000100,
    )
    _import(c, a["id"], after)
    r = c.get(f"/api/assets/{a['id']}/exposure-report")
    assert r.status_code == 200, r.text
    rep = r.json()
    s = rep["summary"]
    assert (s["new"], s["fixed_now"], s["false_positive"], s["accepted_risk"]) == (1, 1, 1, 1)
    assert [i["rule_id"] for i in rep["sections"]["new"]] == ["EXPOSED-TELNET"]
    assert [i["rule_id"] for i in rep["sections"]["verified_fixed"]] == ["EXPOSED-SMB"]
    assert [i["rule_id"] for i in rep["sections"]["still_open"]] == ["EXPOSED-RDP"]
    assert rep["sections"]["accepted_risk"][0]["task"]["risk_until"] == "2027-06-30"
    assert "內部測試" in rep["sections"]["false_positive"][0]["task"]["reason"]
    assert rep["vendors"][0]["name"] == "某某資訊有限公司" and len(rep["vendors"][0]["items"]) == 1
    assert "10.0.0.x" in rep["sections"]["false_positive"][0]["title"]  # internal IP masked by default
    assert "10.0.0.5" in c.get(f"/api/assets/{a['id']}/exposure-report", params={"mask": "false"}).text
    assert rep["sources"][0]["previous"] and rep["latest"]["hosts_covered"] == 2 and rep["watermark"]["exported_by"]
    assert rep["summary"]["unresolved"] == sum(
        rep["summary"][k] for k in ("new", "still_open", "conflict", "pending", "undetermined", "not_retested")
    )
    assert all(rep["summary"][k] == len(v) for k, v in rep["sections"].items())
    assert any("不是完整去識別化" in x for x in rep["limitations"])

    add_member(admin_engine, tenant_a["tenant_id"], "viewer", "viewer2@alpha.test")
    assert login("viewer2@alpha.test").get(f"/api/assets/{a['id']}/exposure-report").status_code == 403
    logs = c.get("/api/audit-logs", params={"action": "report.exposure"}).json()["entries"]
    assert len(logs) == 2


def test_exposure_finding_playbook_cites_official_text(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _import(c, a["id"], nmap(host("203.0.113.2", port(3389, "ms-wbt-server")))).json()["findings"][0]["id"]
    pb = c.get(f"/api/findings/{fid}/playbook").json()
    prevention = next(ph for ph in pb["phases"] if ph["phase"] == "prevention")["items"]
    assert any(it["passage_id"] in ("CISA-PREV-NOEXPOSE", "CISA-PREV-RDP-LIMIT") for it in prevention), prevention


def test_report_compares_each_source_with_its_own_previous_report(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    _import(c, a["id"], nmap(host("203.0.113.2", port(3389, "ms-wbt-server")), services="1-65535", start=2000000000))
    _import(c, a["id"], TW_TABLE.encode(), fmt="vuln_table", source_tool="某資安廠商")
    later = nmap(
        host("203.0.113.2", port(23, "telnet") + extraports("closed", 65534)), services="1-65535", start=2000000100
    )
    _import(c, a["id"], later)
    retest = "弱點名稱,IP/URL,Portname,風險等級\nTLS 1.0 啟用,203.0.113.2,443,低\n"
    _import(c, a["id"], retest.encode(), fmt="vuln_table", source_tool="某資安廠商", covered_hosts="erp.example.test")
    rep = c.get(f"/api/assets/{a['id']}/exposure-report").json()
    assert [i["rule_id"] for i in rep["sections"]["new"]] == [
        "EXPOSED-TELNET"
    ]  # from the nmap source, not the latest import
    fixed = {i["title"] for i in rep["sections"]["verified_fixed"]}
    assert any("RDP" in t for t in fixed) and not any("SQL" in t for t in fixed)
    pending = {i["title"] for i in rep["sections"]["pending"]}
    assert any("SQL" in t for t in pending)  # vendor list silence is not proof
    assert any("TLS" in i["title"] for i in rep["sections"]["still_open"])
    assert len(rep["sources"]) == 2 and all(s["previous"] for s in rep["sources"])
    assert "203.0.113.2" in rep["sections"]["new"][0]["title"]  # documentation/public range is not masked
