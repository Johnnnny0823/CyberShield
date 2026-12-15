"""ADR-045 pre-merge review: verdict states, reconciliation, evidence semantics, import safety."""

from tests.integration.test_exposure_import import _authorized, _import
from tests.unit.test_exposure_parsers import extraports, host, nmap, port

VENDOR = "某資安廠商"


def _vt(c, aid, text, **kw):
    return _import(c, aid, text.encode(), fmt="vuln_table", source_tool=kw.pop("src", VENDOR), **kw)


def test_missing_port_in_retest_is_held_for_confirmation(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    first = _vt(c, a["id"], "弱點名稱,IP/URL,Portname,風險等級\nTLS 1.0 啟用,203.0.113.2,443,低\n").json()["findings"]
    r = _vt(c, a["id"], "弱點名稱,IP/URL,風險等級\nTLS 1.0 啟用,203.0.113.2,低\n", covered_hosts="203.0.113.2")
    new = r.json()["findings"]
    assert new and new[0]["status"] == "needs_confirmation"
    old = c.get(f"/api/findings/{first[0]['id']}").json()
    assert old["status"] == "open"  # not closed by the re-keyed row
    assert not any(e["source_type"] == "rescan_absent" for e in old["evidence"])
    rep = c.get(f"/api/assets/{a['id']}/exposure-report").json()
    assert rep["summary"]["new"] == 0 and rep["summary"]["verified_fixed"] == 0
    assert rep["summary"]["pending"] == 2


def test_renamed_vulnerability_and_ip_vs_hostname_are_held(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    _vt(c, a["id"], "弱點名稱,IP/URL,Portname,風險等級\nSMB Signing Not Required,203.0.113.4,445,中\n")
    r = _vt(c, a["id"], "弱點名稱,IP/URL,Portname,風險等級\nSMB signing not required.,203.0.113.4,445,中\n")
    assert r.json()["findings"][0]["status"] == "needs_confirmation"
    # an unrelated new item on the same host is a genuine new finding
    r = _vt(
        c,
        a["id"],
        "弱點名稱,IP/URL,Portname,風險等級\nApache 版本過舊,203.0.113.4,80,高\n"
        "SMB signing not required.,203.0.113.4,445,中\n",
    )
    st = {f["title"].split("　")[0]: f["status"] for f in r.json()["findings"]}
    assert any("Apache" in k and v == "open" for k, v in st.items())


def test_nmap_service_reclassification_is_held(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    old = _import(c, a["id"], nmap(host("203.0.113.2", port(9443, "unknown")), services="1-65535")).json()
    new = _import(c, a["id"], nmap(host("203.0.113.2", port(9443, "https")), services="1-65535")).json()
    assert (old["findings"][0]["rule_id"], new["findings"][0]["rule_id"]) == ("EXPOSED-OTHER", "EXPOSED-HTTPS")
    assert new["findings"][0]["status"] == "needs_confirmation"
    assert c.get(f"/api/findings/{old['findings'][0]['id']}").json()["status"] == "open"  # not "fixed"


def test_nmap_cannot_close_or_conflict_with_vendor_cve(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    v = _vt(c, a["id"], "弱點名稱,IP/URL,Portname,風險等級,CVE\nOpenSSH 弱點,203.0.113.2,22,高,CVE-2024-6387\n")
    _import(c, a["id"], nmap(host("203.0.113.2", port(22, "ssh")), services="1-65535", start=2000000000))
    _import(
        c, a["id"], nmap(host("203.0.113.2", extraports("closed", 65535)), services="1-65535", start=2000000100)
    )  # port 22 now closed (scan times present: closed only counts when the order is known, V3.1 IR-03)
    vf = c.get(f"/api/findings/{v.json()['findings'][0]['id']}").json()
    assert vf["status"] == "open" and vf["category"] == "vulnerability"
    rep = c.get(f"/api/assets/{a['id']}/exposure-report").json()
    assert rep["summary"]["conflict"] == 0
    assert [i["kind"] for i in rep["sections"]["verified_fixed"]] == ["exposure"]


def test_conflict_only_for_same_check_at_same_location(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    row = "弱點名稱,IP/URL,Portname,風險等級,Plugin ID\nSMB 簽章未啟用,203.0.113.4,445,中,57608\n"
    empty = "弱點名稱,IP/URL,Portname,風險等級,Plugin ID\n"
    _vt(c, a["id"], row, src="廠商甲")
    _vt(c, a["id"], row, src="廠商乙")
    _vt(c, a["id"], empty, src="廠商甲", covered_hosts="203.0.113.4")  # 甲 no longer lists it
    _vt(c, a["id"], row, src="廠商乙")  # 乙 still lists it — duplicate content is rejected
    _vt(c, a["id"], row + "TLS 1.0 啟用,203.0.113.4,443,低,104743\n", src="廠商乙")
    rep = c.get(f"/api/assets/{a['id']}/exposure-report").json()
    assert rep["summary"]["conflict"] == 2, rep["summary"]


def test_duplicate_and_out_of_order_imports_are_rejected(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    later = nmap(host("203.0.113.2", ""), services="1-65535", start=1_800_000_000)
    earlier = nmap(host("203.0.113.2", port(3389, "ms-wbt-server")), services="1-65535", start=1_700_000_000)
    assert _import(c, a["id"], later).status_code == 201
    assert _import(c, a["id"], later).status_code == 409
    r = _import(c, a["id"], earlier)
    assert r.status_code == 409 and "早於" in r.json()["detail"]


def test_ptr_hostname_does_not_widen_scope(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)  # scope includes erp.example.test
    xml = nmap(
        '<host><status state="up"/><address addr="198.51.100.20" addrtype="ipv4"/>'
        '<hostnames><hostname name="erp.example.test" type="PTR"/></hostnames>'
        '<ports><port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port></ports>'
        "</host>"
    )
    r = _import(c, a["id"], xml).json()
    assert r["findings"] == []


def test_device_name_column_does_not_widen_scope(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    r = _vt(c, a["id"], "弱點名稱,設備名稱,IP/URL,風險等級\nX,erp.example.test,198.51.100.30,高\n").json()
    assert r["findings"] == []


def test_external_dtd_and_bad_csv_are_rejected(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    xxe = b'<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://198.51.100.1/x.dtd"><nmaprun/>'
    assert _import(c, a["id"], xxe).status_code == 422
    huge_cell = "弱點名稱,IP/URL,風險等級\n" + "A" * 200_000 + ",203.0.113.2,高\n"
    assert _vt(c, a["id"], huge_cell).status_code == 422
    assert _vt(c, a["id"], '弱點名稱,IP/URL,風險等級\n"unterminated,203.0.113.2,高\n').status_code in (201, 422)


def test_formula_and_markup_cells_are_stored_as_inert_text(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    text = '弱點名稱,IP/URL,風險等級,修補建議\n=HYPERLINK("http://x"),203.0.113.2,高,<img src=x onerror=alert(1)>\n'
    f = _vt(c, a["id"], text).json()["findings"][0]
    got = c.get(f"/api/findings/{f['id']}").json()
    assert got["title"].split("] ", 1)[1].startswith("=HYPERLINK")  # stored verbatim; no CSV export exists
    assert "<img" in got["recommendation"]  # rendered by React as text, never as HTML


def test_out_of_scope_addresses_are_not_stored(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    r = _import(c, a["id"], nmap(host("198.51.100.7", port(445, "microsoft-ds")))).json()
    meta = c.get(f"/api/analyses/{r['id']}").json()
    assert "198.51.100.7" not in str(meta)
