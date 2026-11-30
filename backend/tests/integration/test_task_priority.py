"""P1-1 (UI_UX_REVIEW_2026-11-30): task priority = finding priority at creation; manual changes stick."""

from tests.conftest import add_member, login
from tests.integration.test_analysis_flow import PHISH


def _finding(c, text=PHISH):
    f = c.post("/api/analyses/message", json={"text": text}).json()["findings"][0]
    return c.get(f"/api/findings/{f['id']}").json()


def test_new_task_takes_the_finding_priority(tenant_a):
    c = tenant_a["client"]
    f = _finding(c)
    t = c.post(f"/api/findings/{f['id']}/task", json={}).json()
    assert t["priority"] == f["priority"]
    listed = next(x for x in c.get("/api/findings").json() if x["id"] == f["id"])
    assert listed["priority"] == t["priority"]


def test_simple_mode_group_tasks_take_each_finding_priority(tenant_a):
    c = tenant_a["client"]
    for i in range(3):
        c.post("/api/analyses/message", json={"text": f"{PHISH} {i}"})
    assert c.post("/api/dashboard/simple/groups/phishing/tasks").json()["created"] > 0
    findings = {x["id"]: x["priority"] for x in c.get("/api/findings").json()}
    tasks = c.get("/api/tasks", params={"scope": "all"}).json()
    assert tasks and all(t["priority"] == findings[t["finding"]["id"]] for t in tasks)


def test_manual_priority_is_kept_through_later_task_changes(tenant_a):
    c = tenant_a["client"]
    f = _finding(c)
    t = c.post(f"/api/findings/{f['id']}/task", json={}).json()
    manual = "P5" if t["priority"] != "P5" else "P1"
    assert c.patch(f"/api/tasks/{t['id']}", json={"priority": manual}).json()["priority"] == manual
    c.patch(f"/api/tasks/{t['id']}", json={"status": "in_progress"})
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "已刪除郵件並提醒同仁"})
    assert c.get(f"/api/findings/{f['id']}/task").json()["priority"] == manual
    log = c.get("/api/audit-logs", params={"action": "task.update"}).json()["entries"]
    assert any(e["details"].get("priority") == manual for e in log)  # manual changes are audited


def test_other_tenant_cannot_change_priority(tenant_a, tenant_b):
    f = _finding(tenant_a["client"])
    t = tenant_a["client"].post(f"/api/findings/{f['id']}/task", json={}).json()
    assert tenant_b["client"].patch(f"/api/tasks/{t['id']}", json={"priority": "P1"}).status_code == 404
    assert tenant_a["client"].get(f"/api/findings/{f['id']}/task").json()["priority"] == t["priority"]


def test_verified_task_keeps_its_priority_and_cannot_be_edited(tenant_a, admin_engine):
    c = tenant_a["client"]
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin@alpha.test")
    f = _finding(c)
    t = c.post(f"/api/findings/{f['id']}/task", json={}).json()
    c.post(f"/api/tasks/{t['id']}/submit", json={"note": "已刪除郵件並提醒同仁"})
    done = login("admin@alpha.test").post(f"/api/tasks/{t['id']}/confirm", json={"note": "已確認郵件刪除"}).json()
    assert done["status"] == "verified" and done["priority"] == t["priority"] == f["priority"]
    assert c.patch(f"/api/tasks/{t['id']}", json={"priority": "P1"}).status_code == 409
    assert c.get(f"/api/findings/{f['id']}/task").json()["priority"] == t["priority"]
