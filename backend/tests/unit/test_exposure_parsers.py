"""ADR-045: exposure report parsers — scope filtering, coverage, XML safety, CSV header aliases."""

import pytest

from app.analyzers.exposure.nmap_xml import parse_nmap_xml
from app.analyzers.exposure.scope import Scope, covered, location_of, split_location
from app.analyzers.exposure.vuln_table import parse_vuln_table

pytestmark = pytest.mark.nodb

SCOPE = Scope("公司對外 IP：203.0.113.0/29、erp.example.test，以及 *.shop.example.test")


def nmap(hosts: str, services: str = "1-1000,3389,5000-5001", start: int | None = None) -> bytes:
    st = f' start="{start}"' if start else ""
    return f"""<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.95"{st} startstr="Mon Dec 14 10:00:00 2026">
<scaninfo type="syn" protocol="tcp" numservices="1003" services="{services}"/>
{hosts}
</nmaprun>""".encode()


def host(ip: str, ports: str, name: str = "", state: str = "up") -> str:
    hn = f'<hostnames><hostname name="{name}" type="PTR"/></hostnames>' if name else "<hostnames/>"
    return f'<host><status state="{state}"/><address addr="{ip}" addrtype="ipv4"/>{hn}<ports>{ports}</ports></host>'


def port(n: int, svc: str = "", state: str = "open", product: str = "") -> str:
    s = f'<service name="{svc}" product="{product}"/>' if svc else ""
    return f'<port protocol="tcp" portid="{n}"><state state="{state}"/>{s}</port>'


def test_scope_parsing_and_matching():
    assert SCOPE.contains("203.0.113.5") and not SCOPE.contains("203.0.113.9")
    assert SCOPE.contains("ERP.example.test") and SCOPE.contains("a.shop.example.test")
    assert not SCOPE.contains("example.test") and not SCOPE.contains("198.51.100.1")
    assert Scope("自有程式碼").empty
    assert split_location(location_of("2001:db8::1", "443/tcp")) == ("2001:db8::1", "443/tcp")


def test_nmap_only_open_ports_in_scope():
    data = nmap(
        host(
            "203.0.113.2",
            port(3389, "ms-wbt-server") + port(80, "http") + port(23, state="filtered"),
            "erp.example.test",
        )
        + host("198.51.100.7", port(445, "microsoft-ds"))  # someone else's host in the same report
        + host("203.0.113.3", port(22, "ssh"), state="down")
    )
    r = parse_nmap_xml(data, SCOPE)
    rules = sorted(f.rule_id for f in r.findings)
    assert rules == ["EXPOSED-HTTP", "EXPOSED-RDP"]
    rdp = next(f for f in r.findings if f.rule_id == "EXPOSED-RDP")
    assert rdp.severity == "high" and rdp.location_key == "203.0.113.2:3389/tcp" and "VPN" in rdp.recommendation
    assert r.meta["out_of_scope_count"] == 1 and r.meta["coverage"]["hosts"] == ["203.0.113.2"]
    assert r.tool_status == {"nmap": {"state": "ok", "version": "7.95"}}


def test_nmap_coverage_respects_scanned_ports():
    r = parse_nmap_xml(nmap(host("203.0.113.2", port(22, "ssh") + port(80, state="closed")), services="22,80"), SCOPE)
    cov = r.meta["coverage"]
    assert covered(cov, "203.0.113.2:80/tcp")  # seen closed
    assert not covered(cov, "203.0.113.2:3389/tcp")  # port not scanned this time: absence proves nothing
    assert not covered(cov, "203.0.113.4:80/tcp")  # host not in this report


def extraports(state: str, count: int, reason: str = "", ports: str = "") -> str:
    r = f'<extrareasons reason="{reason}" count="{count}" proto="tcp" ports="{ports}"/>' if ports else ""
    return f'<extraports state="{state}" count="{count}">{r}</extraports>'


def test_nmap_only_closed_ports_prove_absence():
    # Scanned but not listed, with no closed evidence: unknown (G1 of the 2026-12 benchmark).
    cov = parse_nmap_xml(nmap(host("203.0.113.2", ""), services="22,80"), SCOPE).meta["coverage"]
    assert not covered(cov, "203.0.113.2:80/tcp")
    # -Pn on an offline host: "up" (user-set) with every port filtered, as nmap 7.99 writes it.
    data = nmap(host("203.0.113.2", extraports("filtered", 1003, "no-response", "1-1000,3389,5000-5001")))
    assert not covered(parse_nmap_xml(data, SCOPE).meta["coverage"], "203.0.113.2:3389/tcp")
    # open -> filtered is not closed.
    data = nmap(host("203.0.113.2", port(3389, state="filtered") + extraports("closed", 1002)))
    cov = parse_nmap_xml(data, SCOPE).meta["coverage"]
    assert not covered(cov, "203.0.113.2:3389/tcp") and covered(cov, "203.0.113.2:22/tcp")
    # Recent nmap lists the closed ports per reason.
    data = nmap(host("203.0.113.2", extraports("closed", 1003, "conn-refused", "1-1000,3389,5000-5001")))
    assert covered(parse_nmap_xml(data, SCOPE).meta["coverage"], "203.0.113.2:3389/tcp")
    # Older nmap: one count-only group must add up to the unlisted scanned ports, else nothing is proven.
    data = nmap(host("203.0.113.2", port(80, "http") + extraports("closed", 1002)))
    cov = parse_nmap_xml(data, SCOPE).meta["coverage"]
    assert covered(cov, "203.0.113.2:3389/tcp") and not covered(cov, "203.0.113.2:80/tcp")
    data = nmap(host("203.0.113.2", extraports("closed", 500)))
    assert not covered(parse_nmap_xml(data, SCOPE).meta["coverage"], "203.0.113.2:3389/tcp")
    # No scaninfo: the scanned set is unknown, so a count-only group proves nothing.
    data = nmap(host("203.0.113.2", extraports("closed", 1003))).replace(
        b'services="1-1000,3389,5000-5001"', b'services=""'
    )
    assert not covered(parse_nmap_xml(data, SCOPE).meta["coverage"], "203.0.113.2:3389/tcp")


def test_vendor_url_with_ipv6_literal():
    r = parse_vuln_table(
        "弱點名稱,IP/URL,風險等級\nX,https://[2001:db8::11]/x,中\n".encode(), Scope("2001:db8::/64"), "廠商A"
    )
    assert len(r.findings) == 1 and r.meta["out_of_scope_count"] == 0


def test_nmap_rejects_entities_and_non_nmap():
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>'
    with pytest.raises(ValueError, match="實體"):
        parse_nmap_xml(bomb, SCOPE)
    with pytest.raises(ValueError, match="nmaprun"):
        parse_nmap_xml(b"<root/>", SCOPE)


TW_TABLE = """弱點名稱,弱點描述,設備名稱,IP/URL,Portname,風險等級,修補建議
EasyFlow SQL Injection,簽核系統存在 SQL 注入,ERP,https://erp.example.test/login,443,高,更新至廠商修補版本
SMB 簽章未啟用,,檔案伺服器,203.0.113.4,445,中,啟用 SMB 簽章
TLS 1.0 啟用,,ERP,203.0.113.2,443,低,停用 TLS 1.0
外部主機,,X,198.51.100.9,80,高,
OS 資訊,,ERP,203.0.113.2,0,資訊,
"""


def test_vendor_table_utf8_and_big5():
    for enc in ("utf-8", "cp950"):
        r = parse_vuln_table(TW_TABLE.encode(enc), SCOPE, "某資安廠商")
        assert len(r.findings) == 3, enc
        sqli = next(f for f in r.findings if "SQL" in f.title)
        assert sqli.severity == "high" and sqli.location_key == "某資安廠商|erp.example.test:443/tcp"
        assert r.meta["out_of_scope_count"] == 1 and r.meta["skipped_info"] == 1
        assert set(r.meta["coverage"]["hosts"]) == {"erp.example.test", "203.0.113.4", "203.0.113.2"}


def test_nessus_csv_rows_merge_per_plugin_and_port():
    csv_text = (
        "Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution\n"
        "97833,CVE-2017-0143,9.3,Critical,203.0.113.4,tcp,445,MS17-010,s,d,Apply MS17-010\n"
        "97833,CVE-2017-0144,9.3,Critical,203.0.113.4,tcp,445,MS17-010,s,d,Apply MS17-010\n"
        "19506,,,None,203.0.113.4,tcp,0,Nessus Scan Information,s,d,n/a\n"
    )
    r = parse_vuln_table(csv_text.encode(), SCOPE, "Nessus", "10.8")
    assert len(r.findings) == 1
    f = r.findings[0]
    assert f.rule_id == "97833" and f.severity == "critical" and "CVE-2017-0144" in f.description


def test_table_requires_core_columns():
    with pytest.raises(ValueError, match="風險等級"):
        parse_vuln_table("弱點名稱,IP\nx,203.0.113.2\n".encode(), SCOPE, "v")


def test_scope_tolerates_chinese_text_around_hosts():
    s = Scope("公司固定 IP 203.0.113.0/28 與 erp.demo-a.test（合成示範）；備援：198.51.100.1。")
    assert s.contains("erp.demo-a.test") and s.contains("203.0.113.9") and s.contains("198.51.100.1")
    assert Scope("IP：203.0.113.5與erp.example.test").contains("erp.example.test")


def test_specific_port_beats_generic_http_name():
    from app.analyzers.exposure.services import classify

    assert classify(5001, "http").key == "nas"
    assert classify(8080, "http").key == "http" and classify(3389, "ms-wbt-server").key == "rdp"


def test_ipv6_coverage_uses_bare_address_and_closed_ports():
    v6 = '<host><status state="up"/><address addr="2001:db8::5" addrtype="ipv6"/><ports>{}</ports></host>'
    scope = Scope("2001:db8::/64")
    cov = parse_nmap_xml(nmap(v6.format(port(22, state="closed")), services="22"), scope).meta["coverage"]
    assert covered(cov, location_of("2001:db8::5", "22/tcp"))
    cov = parse_nmap_xml(nmap(v6.format(port(22, state="filtered")), services="22"), scope).meta["coverage"]
    assert not covered(cov, location_of("2001:db8::5", "22/tcp"))


def test_ir01_vendor_coverage_never_proves_a_closed_port():
    from app.analyzers.exposure.scope import closed_port_observed, host_covered

    vendor = parse_vuln_table(TW_TABLE.encode(), SCOPE, "nmap").meta["coverage"]
    assert host_covered(vendor, "203.0.113.2:3389/tcp")  # the list covers the host ...
    assert not closed_port_observed(vendor, "203.0.113.2:3389/tcp")  # ... but says nothing about a closed port
    scan = parse_nmap_xml(nmap(host("203.0.113.2", port(3389, state="closed"))), SCOPE).meta["coverage"]
    assert closed_port_observed(scan, "203.0.113.2:3389/tcp")


def test_ir03_incomplete_run_and_duplicate_hosts_prove_nothing_closed():
    from app.analyzers.exposure.scope import closed_port_observed

    closed = host("203.0.113.2", port(3389, state="closed"))
    err = nmap(closed).replace(b"</nmaprun>", b'<runstats><finished exit="error"/></runstats></nmaprun>')
    r = parse_nmap_xml(err, SCOPE)
    assert r.meta["run_complete"] is False
    assert not closed_port_observed(r.meta["coverage"], "203.0.113.2:3389/tcp")
    ok = nmap(closed).replace(b"</nmaprun>", b'<runstats><finished exit="success"/></runstats></nmaprun>')
    assert closed_port_observed(parse_nmap_xml(ok, SCOPE).meta["coverage"], "203.0.113.2:3389/tcp")
    twice = nmap(closed + host("203.0.113.2", port(3389, state="filtered")))
    r = parse_nmap_xml(twice, SCOPE)
    assert not closed_port_observed(r.meta["coverage"], "203.0.113.2:3389/tcp")
    assert any("出現多次" in x for x in r.limitations)
