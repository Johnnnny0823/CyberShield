"""ADR-045 review: possible-match rules between reports of the same source."""

from app.analyzers.exposure.reconcile import Item, possible_match

V = "vuln_report"


def it(rule, loc, name, src=V):
    return Item("k", rule, loc, name, src)


def test_missing_port_ip_vs_hostname_and_rename_are_possible_matches():
    assert "連接埠" in possible_match(it("1", "203.0.113.2:443/tcp", "TLS 1.0"), it("1", "203.0.113.2", "TLS 1.0"))
    assert "IP" in possible_match(
        it("1", "203.0.113.2:443/tcp", "TLS 1.0"), it("1", "erp.example.test:443/tcp", "TLS 1.0")
    )
    assert possible_match(
        it("VULN-a", "203.0.113.4:445/tcp", "SMB Signing Not Required"),
        it("VULN-b", "203.0.113.4:445/tcp", "SMB signing not required."),
    )


def test_unrelated_items_are_not_matched():
    assert (
        possible_match(it("VULN-a", "203.0.113.4:445/tcp", "SMB 簽章"), it("VULN-b", "203.0.113.4:80/tcp", "SMB 簽章"))
        is None
    )
    assert (
        possible_match(
            it("VULN-a", "203.0.113.4:445/tcp", "SMB 簽章未啟用"),
            it("VULN-b", "203.0.113.4:445/tcp", "Apache 版本過舊"),
        )
        is None
    )
    assert possible_match(it("1", "203.0.113.2:443/tcp", "TLS"), it("1", "203.0.113.3:443/tcp", "TLS")) is None
    # different evidence kinds (service exposure vs vulnerability list) never match
    assert (
        possible_match(
            it("EXPOSED-SSH", "203.0.113.2:22/tcp", "", "exposure_scan"), it("1", "203.0.113.2:22/tcp", "OpenSSH")
        )
        is None
    )


def test_nmap_same_port_new_service_is_possible_match():
    s = "exposure_scan"
    assert possible_match(
        it("EXPOSED-OTHER", "203.0.113.2:9443/tcp", "", s), it("EXPOSED-HTTPS", "203.0.113.2:9443/tcp", "", s)
    )
    assert (
        possible_match(it("EXPOSED-RDP", "203.0.113.2:3389/tcp", "", s), it("EXPOSED-SSH", "203.0.113.2:22/tcp", "", s))
        is None
    )


def test_ports_limited_label():
    from app.routers.reports import _ports_limited

    assert not _ports_limited(None)
    assert not _ports_limited({"tcp": [[1, 65535]]})
    assert not _ports_limited({"tcp": [[1, 1000], [1001, 65535]]})
    assert _ports_limited({"tcp": [[22, 22], [80, 80]]})
    assert _ports_limited({"tcp": [[1, 65535]], "udp": [[53, 53]]})
