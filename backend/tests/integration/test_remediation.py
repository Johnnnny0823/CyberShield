"""ADR-037: remediation tasks — assignment, steps, and completion that is VERIFIED (rescan or second person)."""

from datetime import date, timedelta

from sqlalchemy import text

from app.worker import process_one
from tests.conftest import add_member, login
from tests.integration.test_analysis_flow import EVIL_SKILL, PHISH, _asset, _zip

VULN = _zip({"a.py": 'TOKEN="ghp_' + "Z" * 36 + '"\n', "b.py": "x = 1\n"})
FIXED = _zip({"a.py": "import os\nTOKEN = os.environ['TOKEN']\n", "b.py": "x = 1\n"})
CLEAN_SKILL = b"---\nname: helper\ndescription: x\n---\nSummarise the text the user provides.\n"


def _scan(c, asset_id, data):
    r = c.post("/api/analyses/code-scan", data={"asset_id": asset_id}, files={"file": ("s.zip", data)})
    assert r.status_code == 202, r.text
    assert process_one()
    return c.get(f"/api/analyses/{r.json()['id']}").json()


def test_code_scan_task_is_verified_only_by_rescan(tenant_a, admin_engine):
    c = tenant_a["client"]
    uid = add_member(admin_engine, tenant_a["tenant_id"], "analyst", "dev@alpha.test")
    asset = _asset(c)
    c.post(f"/api/assets/{asset['id']}/authorize", json={"scope": "自有程式碼", "attest": True})
    fid = next(f["id"] for f in _scan(c, asset["id"], VULN)["findings"] if f["rule_id"] == "CS-SECRET-PATTERN")

    t = c.post(f"/api/findings/{fid}/task", json={"owner_user_id": str(uid)}).json()
    assert t["verification_method"] == "rescan" and t["owner"]["name"] == "dev@alpha.test"
    assert t["status"] == "todo" and t["priority"].startswith("P") and t["steps"][-1]["text"].startswith("修正後")
    assert c.post(f"/api/findings/{fid}/task", json={}).status_code == 409  # one task per finding

    dev = login("dev@alpha.test")
    assert dev.get("/api/tasks", params={"scope": "mine"}).json()[0]["id"] == t["id"]
    steps = [{**s, "done": True} for s in t["steps"]]
    assert dev.patch(f"/api/tasks/{t['id']}", json={"steps": steps, "status": "in_progress"}).status_code == 200
    # ticking every step is NOT verification
    assert dev.patch(f"/api/tasks/{t['id']}", json={"status": "verified"}).status_code == 422
    assert c.patch(f"/api/findings/{fid}/status", json={"status": "remediated"}).status_code == 409
    # a second person cannot "confirm" something that can be rescanned
    sub = dev.post(f"/api/tasks/{t['id']}/submit", json={"note": "改用環境變數"}).json()
    assert sub["status"] == "fix_submitted"
    assert c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "看起來好了"}).status_code == 409

    # the fix did not actually land: rescan still finds it
    _scan(c, asset["id"], VULN)
    t2 = c.get(f"/api/findings/{fid}/task").json()
    assert t2["status"] == "verification_failed" and "仍偵測到" in t2["verification_note"]
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"

    dev.post(f"/api/tasks/{t['id']}/submit", json={"note": "這次真的改了"})
    _scan(c, asset["id"], FIXED)
    t3 = c.get(f"/api/findings/{fid}/task").json()
    assert t3["status"] == "verified" and t3["verified_by"] == "系統（重新掃描）" and t3["verification_analysis_id"]
    assert c.get(f"/api/findings/{fid}").json()["status"] == "remediated"
    assert dev.get("/api/tasks", params={"scope": "mine"}).json() == []  # closed tasks leave the to-do list


def test_skill_audit_rescan_verifies_task(tenant_a):
    c = tenant_a["client"]
    asset = _asset(c, type="ai_skill", name="helper skill")
    r = c.post("/api/analyses/skill", data={"asset_id": asset["id"]}, files={"file": ("SKILL.md", EVIL_SKILL)}).json()
    fid = r["findings"][0]["id"]
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    assert t["verification_method"] == "rescan"
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "移除遠端執行指令"})
    c.post("/api/analyses/skill", data={"asset_id": asset["id"]}, files={"file": ("SKILL.md", CLEAN_SKILL)})
    assert c.get(f"/api/findings/{fid}/task").json()["status"] == "verified"
    assert c.get(f"/api/findings/{fid}").json()["status"] == "remediated"


def test_message_finding_needs_a_second_person(tenant_a, admin_engine, admin_session):
    c = tenant_a["client"]  # owner
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin@alpha.test")
    uid = add_member(admin_engine, tenant_a["tenant_id"], "analyst", "staff@alpha.test")
    fid = c.post("/api/analyses/message", json={"text": PHISH}).json()["findings"][0]["id"]
    t = c.post(f"/api/findings/{fid}/task", json={"owner_user_id": str(uid)}).json()
    assert t["verification_method"] == "second_person" and "人工確認" in t["verification_hint"]
    assert c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "ok"}).status_code == 409  # nothing submitted yet
    staff = login("staff@alpha.test")
    staff.post(f"/api/tasks/{t['id']}/submit", json={"note": "已刪除郵件並提醒同仁"})
    assert staff.post(f"/api/tasks/{t['id']}/confirm", json={"note": "ok"}).status_code == 403  # analyst
    admin = login("admin@alpha.test")
    done = admin.post(f"/api/tasks/{t['id']}/confirm", json={"note": "已確認郵件刪除"}).json()
    assert done["status"] == "verified" and done["verified_by"] == "admin@alpha.test"
    detail = c.get(f"/api/findings/{fid}").json()
    assert detail["status"] == "remediated"
    assert any("人工確認，未經重新掃描驗證" in e["excerpt"] for e in detail["evidence"])
    actions = set(admin_session.execute(text("SELECT action FROM audit_logs")).scalars())
    assert {"task.create", "task.submit_fix", "task.confirm"} <= actions


def test_submitter_cannot_confirm_own_fix(tenant_a, admin_engine):
    c = tenant_a["client"]
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin@alpha.test")
    fid = c.post("/api/analyses/message", json={"text": PHISH}).json()["findings"][0]["id"]
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "已處理"})
    assert c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "我確認"}).status_code == 403


def test_accept_risk_false_positive_and_reopen(tenant_a, admin_engine):
    c = tenant_a["client"]
    add_member(admin_engine, tenant_a["tenant_id"], "analyst", "a@alpha.test")
    fids = [f["id"] for f in c.post("/api/analyses/message", json={"text": PHISH}).json()["findings"][:2]]
    t1 = c.post(f"/api/findings/{fids[0]}/task", json={}).json()
    t2 = c.post(f"/api/findings/{fids[1]}/task", json={}).json()
    past = (date.today() - timedelta(days=1)).isoformat()
    future = (date.today() + timedelta(days=90)).isoformat()
    assert (
        c.post(f"/api/tasks/{t1['id']}/accept-risk", json={"reason": "暫無替代方案", "until": past}).status_code == 422
    )
    assert (
        login("a@alpha.test")
        .post(f"/api/tasks/{t1['id']}/accept-risk", json={"reason": "暫無替代方案", "until": future})
        .status_code
        == 403
    )
    r = c.post(f"/api/tasks/{t1['id']}/accept-risk", json={"reason": "暫無替代方案", "until": future}).json()
    assert r["status"] == "risk_accepted" and c.get(f"/api/findings/{fids[0]}").json()["status"] == "accepted_risk"
    assert c.patch(f"/api/tasks/{t1['id']}", json={"status": "in_progress"}).status_code == 409
    assert (
        c.post(f"/api/tasks/{t2['id']}/false-positive", json={"reason": "內部測試信"}).json()["status"]
        == "false_positive"
    )
    assert c.post(f"/api/tasks/{t1['id']}/reopen").json()["status"] == "todo"
    assert c.get(f"/api/findings/{fids[0]}").json()["status"] == "open"


def test_tasks_are_tenant_isolated(tenant_a, tenant_b):
    fid = tenant_a["client"].post("/api/analyses/message", json={"text": PHISH}).json()["findings"][0]["id"]
    t = tenant_a["client"].post(f"/api/findings/{fid}/task", json={}).json()
    b = tenant_b["client"]
    assert b.get("/api/tasks", params={"scope": "all"}).json() == []
    assert b.patch(f"/api/tasks/{t['id']}", json={"priority": "P1"}).status_code == 404
    assert b.post(f"/api/tasks/{t['id']}/submit", json={"note": "xx"}).status_code == 404
    # cannot assign a member of another company
    fid2 = tenant_a["client"].post("/api/analyses/message", json={"text": PHISH + " 2"}).json()["findings"][0]["id"]
    r = tenant_a["client"].post(f"/api/findings/{fid2}/task", json={"owner_user_id": str(tenant_b["user_id"])})
    assert r.status_code == 422
    names = [m["name"] for m in tenant_a["client"].get("/api/users/assignable").json()]
    assert names and all("Beta" not in n for n in names)


# ----------------------------------------------------------------------------- ADR-041
def test_accepted_risk_reopens_after_review_date(tenant_a, admin_session):
    from datetime import date, timedelta

    from sqlalchemy import update

    from app.models import RemediationTask

    c = tenant_a["client"]
    fid = c.post("/api/analyses/message", json={"text": PHISH}).json()["findings"][0]["id"]
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    until = (date.today() + timedelta(days=10)).isoformat()
    r = c.post(f"/api/tasks/{t['id']}/accept-risk", json={"reason": "暫時沒有替代方案", "until": until}).json()
    assert r["risk_expiring_soon"] is True  # within 14 days
    admin_session.execute(update(RemediationTask).values(risk_until=date.today() - timedelta(days=1)))
    admin_session.commit()
    again = c.get(f"/api/findings/{fid}/task").json()
    assert again["status"] == "todo" and "到期" in again["verification_note"]
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"
    actions = set(admin_session.execute(text("SELECT action FROM audit_logs")).scalars())
    assert "task.risk_expired" in actions


def test_single_admin_company_self_confirms_only_after_cooldown(tenant_a, admin_session):
    from datetime import timedelta

    from sqlalchemy import update

    from app.models import RemediationTask, now

    c = tenant_a["client"]  # the only owner/admin of Alpha Co
    fid = c.post("/api/analyses/message", json={"text": PHISH}).json()["findings"][0]["id"]
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "已刪除郵件並提醒同仁"})
    early = c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "我已逐一確認每位同仁的信箱都已刪除該郵件"})
    assert early.status_code == 409 and "等待" in early.json()["detail"]
    admin_session.execute(update(RemediationTask).values(submitted_at=now() - timedelta(days=4)))
    admin_session.commit()
    assert c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "好了"}).status_code == 422  # needs specifics
    ok = c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "我已逐一確認每位同仁的信箱都已刪除該郵件"}).json()
    assert ok["status"] == "verified" and ok["self_attested"] is True
    ev = c.get(f"/api/findings/{fid}").json()["evidence"]
    assert any("未經獨立驗證" in e["excerpt"] for e in ev)


def test_multi_admin_company_cannot_self_confirm_even_after_cooldown(tenant_a, admin_engine, admin_session):
    from datetime import timedelta

    from sqlalchemy import update

    from app.models import RemediationTask, now

    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin2@alpha.test")
    c = tenant_a["client"]
    fid = c.post("/api/analyses/message", json={"text": PHISH}).json()["findings"][0]["id"]
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "已處理"})
    admin_session.execute(update(RemediationTask).values(submitted_at=now() - timedelta(days=30)))
    admin_session.commit()
    r = c.post(f"/api/tasks/{t['id']}/confirm", json={"note": "我已逐一確認每位同仁的信箱都已刪除該郵件"})
    assert r.status_code == 403 and "其他管理者" in r.json()["detail"]


def test_regression_after_verified_fix_reopens_instead_of_duplicating(tenant_a):
    c = tenant_a["client"]
    asset = _asset(c)
    c.post(f"/api/assets/{asset['id']}/authorize", json={"scope": "自有程式碼", "attest": True})
    fid = next(f["id"] for f in _scan(c, asset["id"], VULN)["findings"] if f["rule_id"] == "CS-SECRET-PATTERN")
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    _scan(c, asset["id"], FIXED)
    assert c.get(f"/api/findings/{fid}/task").json()["status"] == "verified"
    _scan(c, asset["id"], VULN)  # the secret comes back
    t2 = c.get(f"/api/findings/{fid}/task").json()
    assert t2["status"] == "verification_failed" and "回歸" in t2["verification_note"]
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"
    same = [f for f in c.get("/api/findings", params={"status": ""}).json() if f["rule_id"] == "CS-SECRET-PATTERN"]
    assert len(same) == 1 and t["id"] == t2["id"]


def test_rescan_does_not_duplicate_decided_findings(tenant_a):
    """A finding closed as accepted risk / false positive is still observed by the next scan: keep the decision."""
    c = tenant_a["client"]
    asset = _asset(c)
    c.post(f"/api/assets/{asset['id']}/authorize", json={"scope": "自有程式碼", "attest": True})
    fid = next(f["id"] for f in _scan(c, asset["id"], VULN)["findings"] if f["rule_id"] == "CS-SECRET-PATTERN")
    t = c.post(f"/api/findings/{fid}/task", json={}).json()
    until = (date.today() + timedelta(days=60)).isoformat()
    assert (
        c.post(f"/api/tasks/{t['id']}/accept-risk", json={"reason": "測試用假金鑰", "until": until}).status_code == 200
    )
    again = _scan(c, asset["id"], VULN)
    assert all(f["rule_id"] != "CS-SECRET-PATTERN" or f["id"] == fid for f in again["findings"])
    assert c.get(f"/api/findings/{fid}").json()["status"] == "accepted_risk"
    listed = c.get("/api/findings", params={"asset_id": asset["id"]}).json()
    assert [f["id"] for f in listed if f["rule_id"] == "CS-SECRET-PATTERN"] == [fid]
