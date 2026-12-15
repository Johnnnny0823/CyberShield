"""GOAL V3.1 independent-review regressions (IR-01..IR-03).

IR-01 cross-format evidence: a vendor list can never produce (or block) an nmap "closed" verdict, whatever name it uses.
IR-02 verification semantics: scan observation, second-person and self-attested closure are never shown as one thing.
IR-03 comparability: no automatic verdict when the order of observations is unknown or the scan record is incomplete.
"""

import uuid
from datetime import timedelta

from sqlalchemy import update

from app.models import Evidence, Finding, RemediationTask, now
from tests.conftest import add_member, login
from tests.integration.test_exposure_import import _authorized, _import
from tests.unit.test_exposure_parsers import extraports, host, nmap, port

T1, T2, T3 = 2000000000, 2000000100, 2000000200


def _rdp(c, asset_id, start=T1):
    r = _import(c, asset_id, nmap(host("203.0.113.2", port(3389, "ms-wbt-server")), start=start))
    assert r.status_code == 201, r.text
    return r.json()["findings"][0]["id"]


def _report(c, asset_id):
    return c.get(f"/api/assets/{asset_id}/exposure-report").json()


def _section_of(rep, fid):
    return next((k for k, items in rep["sections"].items() for i in items if i["id"] == fid), None)


def _item(rep, fid):
    return next(i for items in rep["sections"].values() for i in items if i["id"] == fid)


# ---------------------------------------------------------------- IR-01


def test_ir01_vendor_list_named_nmap_cannot_close_nmap_finding(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    # A CSV that covers the host (explicitly) and simply does not list 3389, under the scanner's own name.
    codes = []
    for name in ("nmap", "Nmap", " NMAP "):
        r = _import(
            c,
            a["id"],
            f"弱點名稱,IP/URL,風險等級\nTLS 1.0 啟用 {name},203.0.113.2,低\n".encode(),
            fmt="vuln_table",
            source_tool=name,
            covered_hosts="203.0.113.2",
        )
        codes.append((name, r.status_code, r.json().get("detail", "")))
        # the outcome that matters: the nmap finding is not closed by a vendor list
        f = c.get(f"/api/findings/{fid}").json()
        assert f["status"] == "open", (name, f["status"])
        assert not any(e["source_type"] in ("rescan", "rescan_absent") for e in f["evidence"])
    # and the reserved name is refused with a reason
    assert all(code == 422 and "nmap" in detail for _, code, detail in codes), codes


def test_ir01_cross_format_same_name_history_gives_no_automatic_verdict(tenant_a, admin_session):
    """Defence in depth for data stored before the name rule: same tool name, different evidence format."""
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    vendor = _import(
        c,
        a["id"],
        "弱點名稱,IP/URL,Portname,風險等級\nRDP 弱點,203.0.113.2,3389,高\n".encode(),
        fmt="vuln_table",
        source_tool="legacy-scanner",
    ).json()["findings"][0]["id"]
    # simulate legacy rows: the vendor list was stored under the name "nmap"
    admin_session.execute(update(Evidence).where(Evidence.tool == "legacy-scanner").values(tool="nmap"))
    admin_session.commit()
    # 1) a vendor-format retest under that name must not close the nmap finding
    from app.analyzers.base import AnalyzerResult
    from app.db import bind_tenant, session_scope
    from app.findings_service import persist
    from app.models import Asset

    csv_retest = AnalyzerResult(
        findings=[],
        limitations=[],
        meta={"tools": ["nmap"], "format": "vuln_table", "coverage": {"hosts": ["203.0.113.2"], "ports": None}},
        tool_status={"nmap": {"state": "ok", "version": "unknown"}},
    )
    with session_scope() as db:
        bind_tenant(db, tenant_a["tenant_id"])
        persist(
            db,
            tenant_id=tenant_a["tenant_id"],
            user_id=None,
            kind="exposure_import",
            module="exposure",
            title="legacy",
            input_bytes=b"legacy-csv",
            result=csv_retest,
            asset=db.get(Asset, uuid.UUID(a["id"])),
            data_origin="synthetic",
        )
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"
    assert not any(e["source_type"] == "rescan" for e in c.get(f"/api/findings/{fid}").json()["evidence"])
    # (the same-format, same-name vendor item correctly became "pending" from that list)
    before = c.get(f"/api/findings/{vendor}").json()
    # 2) an nmap closed report must not move the vendor-format item at all (not even to "pending")
    _import(c, a["id"], nmap(host("203.0.113.2", port(3389, state="closed")), start=T2))
    assert c.get(f"/api/findings/{fid}").json()["status"] == "remediated"
    after = c.get(f"/api/findings/{vendor}").json()
    assert after["status"] == before["status"] == "open"
    assert len(after["evidence"]) == len(before["evidence"])


def test_ir01_report_groups_sources_by_format_and_name(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    _rdp(c, a["id"])
    _import(
        c,
        a["id"],
        "弱點名稱,IP/URL,風險等級\nTLS 1.0 啟用,203.0.113.2,低\n".encode(),
        fmt="vuln_table",
        source_tool="nmap-results-team",
    )
    rep = _report(c, a["id"])
    assert len(rep["sources"]) == 2
    assert {s["latest"]["format"] for s in rep["sources"]} == {"nmap_xml", "vuln_table"}


# ---------------------------------------------------------------- IR-02


def _vendor_item(c, asset_id, source="某資安廠商"):
    r = _import(
        c, asset_id, "弱點名稱,IP/URL,風險等級\nTLS 1.0 啟用,203.0.113.2,低\n".encode(), fmt="vuln_table",
        source_tool=source,
    )  # fmt: skip
    assert r.status_code == 201, r.text
    return r.json()["findings"][0]["id"]


def test_ir02_second_person_closure_is_not_reported_as_scan_verified(tenant_a, admin_engine):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _vendor_item(c, a["id"])
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    assert t["verification_method"] == "second_person"
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "廠商已停用 TLS 1.0 並附複測截圖"})
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin-ir02@alpha.test")
    other = login("admin-ir02@alpha.test")
    done = other.post(f"/api/tasks/{t['id']}/confirm", json={"note": "已對照廠商複測報告"}).json()
    assert done["status"] == "verified"
    rep = _report(c, a["id"])
    assert rep["summary"]["verified_fixed"] == 0, "person-confirmed item counted as scan-verified"
    assert _section_of(rep, fid) == "manually_confirmed"
    assert "另一位管理者" in _item(rep, fid)["state_reason"]
    assert rep["summary"]["fixed_now"] == 0
    assert done["verification_basis"] == "second_person"
    assert "未經掃描驗證" in done["verification_basis_zh"]
    dash = c.get("/api/dashboard/simple").json()["tasks"]
    assert dash["verified_by_scan"] == 0 and dash["confirmed_by_person"] == 1


def test_ir02_self_attested_closure_is_labelled_as_such(tenant_a, admin_session):
    c = tenant_a["client"]  # the only admin of Alpha Co
    a = _authorized(c)
    fid = _vendor_item(c, a["id"])
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "已停用 TLS 1.0"})
    admin_session.execute(update(RemediationTask).values(submitted_at=now() - timedelta(days=4)))
    admin_session.commit()
    done = c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "我已用瀏覽器與 openssl 逐一確認只接受 TLS 1.2"})
    assert done.status_code == 200, done.text
    rep = _report(c, a["id"])
    assert rep["summary"]["verified_fixed"] == 0, "self-attested item counted as scan-verified"
    assert _section_of(rep, fid) == "manually_confirmed"
    assert "自我確認" in _item(rep, fid)["state_reason"]
    assert done.json()["verification_basis"] == "self_attested"


def test_ir02_scan_closure_note_says_closed_not_absent(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    c.post(f"/api/findings/{fid}/task", json={})
    _import(c, a["id"], nmap(host("203.0.113.2", port(3389, state="closed")), start=T2))
    task = c.get(f"/api/findings/{fid}/task").json()
    assert task["status"] == "verified"
    assert "未再偵測到" not in task["verification_note"], task["verification_note"]
    assert "closed" in task["verification_note"]
    assert "不代表" in task["verification_note"]
    assert task["verification_basis"] == "scan_observation"
    rep = _report(c, a["id"])
    assert _section_of(rep, fid) == "verified_fixed"
    dash = c.get("/api/dashboard/simple").json()["tasks"]
    assert dash["verified_by_scan"] == 1 and dash["confirmed_by_person"] == 0


def test_ir02_remediated_without_any_basis_is_not_verified(tenant_a, admin_session):
    """A historical 'remediated' status with no scan or person record behind it is insufficient evidence."""
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _vendor_item(c, a["id"])
    admin_session.execute(update(Finding).where(Finding.id == uuid.UUID(fid)).values(status="remediated"))
    admin_session.commit()
    rep = _report(c, a["id"])
    assert _section_of(rep, fid) == "undetermined"
    assert "證據不足" in _item(rep, fid)["state_reason"]


# ---------------------------------------------------------------- IR-03


def test_ir03_rescan_without_scan_time_gives_no_verdict(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    r = _import(c, a["id"], nmap(host("203.0.113.2", port(3389, state="closed"))))  # no start attribute
    assert r.status_code == 201
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"
    rep = _report(c, a["id"])
    assert _section_of(rep, fid) == "undetermined"
    assert "掃描時間" in _item(rep, fid)["state_reason"]


def test_ir03_earlier_report_without_scan_time_makes_order_unknown(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    r = _import(c, a["id"], nmap(host("203.0.113.2", port(3389, "ms-wbt-server"))))  # no start
    fid = r.json()["findings"][0]["id"]
    _import(c, a["id"], nmap(host("203.0.113.2", port(3389, state="closed")), start=T2))
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"


def test_ir03_incomplete_nmap_run_gives_no_verdict(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    data = nmap(host("203.0.113.2", port(3389, state="closed")), start=T2).replace(
        b"</nmaprun>",
        b'<runstats><finished time="2000000150" exit="error" errormsg="interrupted"/></runstats></nmaprun>',
    )
    r = _import(c, a["id"], data)
    assert r.status_code == 201
    assert any("未正常完成" in x for x in r.json()["summary"]["limitations"])
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"


def test_ir03_contradictory_host_entries_give_no_verdict(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    twice = host("203.0.113.2", port(3389, state="closed")) + host("203.0.113.2", port(3389, state="filtered"))
    _import(c, a["id"], nmap(twice, start=T2))
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"
    # the other order too: the later entry must not win (c90889b kept only the last entry's closed ports)
    swapped = host("203.0.113.2", port(3389, state="filtered")) + host("203.0.113.2", port(3389, state="closed"))
    _import(c, a["id"], nmap(swapped, start=T3))
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"


def test_ir03_different_address_for_same_name_is_not_comparable(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    moved = host("203.0.113.3", port(3389, state="closed"), name="erp.example.test")
    _import(c, a["id"], nmap(moved, start=T2))
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"


def test_ir03_closed_evidence_is_limited_to_that_observation(tenant_a):
    c = tenant_a["client"]
    a = _authorized(c)
    fid = _rdp(c, a["id"])
    _import(c, a["id"], nmap(host("203.0.113.2", port(3389, state="closed")), start=T2))
    ev = next(e for e in c.get(f"/api/findings/{fid}").json()["evidence"] if e["source_type"] == "rescan")
    assert "掃描位置" in ev["detail"] and "該次" in ev["detail"]
    # a later same-source report that cannot see the port: the earlier closed result is history, not current state
    _import(c, a["id"], nmap(host("203.0.113.2", extraports("filtered", 1003, "no-response", "1-1000,3389,5000-5001")),
                             start=T3))  # fmt: skip
    rep = _report(c, a["id"])
    assert _section_of(rep, fid) == "undetermined"
    assert "曾" in _item(rep, fid)["state_reason"] and "closed" in _item(rep, fid)["state_reason"]
    # and a later closed report confirms it again
    _import(c, a["id"], nmap(host("203.0.113.2", port(3389, state="closed")), start=T3 + 100))
    assert _section_of(_report(c, a["id"]), fid) == "verified_fixed"
