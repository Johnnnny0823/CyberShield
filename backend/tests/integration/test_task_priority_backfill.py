"""P1-1 data repair (app.task_priority_backfill): dry run, apply, idempotence, rollback, what is never touched."""

from sqlalchemy import text

from app import task_priority_backfill as tpb
from tests.conftest import add_member, login
from tests.integration.test_analysis_flow import PHISH


def _task(c, text_=PHISH):
    found = c.post("/api/analyses/message", json={"text": text_}).json()["findings"]
    # A finding whose correct priority differs from the bug value, so the pre-fix state is distinguishable.
    f = next(x for x in (c.get(f"/api/findings/{y['id']}").json() for y in found) if x["priority"] != "P3")
    return f, c.post(f"/api/findings/{f['id']}/task", json={}).json()


def _force(admin_session, task_id, priority):
    """Recreate the pre-fix state: the bug stored P3 for every task."""
    admin_session.execute(text("UPDATE remediation_tasks SET priority=:p WHERE id=:i"), {"p": priority, "i": task_id})
    admin_session.commit()


def _prio(admin_session, task_id):
    return admin_session.execute(text("SELECT priority FROM remediation_tasks WHERE id=:i"), {"i": task_id}).scalar()


def _audit_count(admin_session, action):
    return admin_session.execute(text("SELECT count(*) FROM audit_logs WHERE action=:a"), {"a": action}).scalar()


def test_backfill_fixes_only_bug_rows_and_can_be_rolled_back(tenant_a, tenant_b, admin_engine, admin_session):
    a, b = tenant_a["client"], tenant_b["client"]
    f1, bug = _task(a, PHISH)  # open task still at the bug value
    _force(admin_session, bug["id"], "P3")
    _f2, manual = _task(a, PHISH + " 2")  # a person chose P3: must stay
    a.patch(f"/api/tasks/{manual['id']}", json={"priority": "P3"})
    _f3, odd = _task(a, PHISH + " 3")  # a mismatch the bug cannot explain: report only
    odd_value = "P5" if odd["priority"] != "P5" else "P1"  # neither correct nor the bug value
    _force(admin_session, odd["id"], odd_value)
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin@alpha.test")
    _f4, closed = _task(a, PHISH + " 4")  # verified history: report only
    a.post(f"/api/tasks/{closed['id']}/submit", json={"note": "已刪除郵件並提醒同仁"})
    login("admin@alpha.test").post(f"/api/tasks/{closed['id']}/confirm", json={"note": "已確認郵件刪除"})
    _force(admin_session, closed["id"], "P3")
    _fb, other = _task(b, PHISH)  # another company, same bug
    _force(admin_session, other["id"], "P3")

    dry = tpb.run()
    assert dry["mode"] == "dry-run" and dry["run"] is None
    by_tenant = {t["tenant_id"]: t for t in dry["tenants"]}
    ta = by_tenant[str(tenant_a["tenant_id"])]
    assert ta["counts"] == {"fix": 1, "manual": 1, "unexplained": 1, "closed_history": 1}
    assert ta["to_change_by_status"] == {"todo": 1}
    assert ta["changes"] == [{"task": bug["id"], "status": "todo", "from": "P3", "to": f1["priority"]}]
    assert by_tenant[str(tenant_b["tenant_id"])]["counts"] == {"fix": 1}
    assert _prio(admin_session, bug["id"]) == "P3" and _audit_count(admin_session, tpb.ACTION) == 0  # nothing written

    done = tpb.run(apply=True)
    assert _prio(admin_session, bug["id"]) == f1["priority"]
    assert _prio(admin_session, other["id"]) != "P3"
    assert _prio(admin_session, manual["id"]) == "P3"
    assert _prio(admin_session, odd["id"]) == odd_value
    assert _prio(admin_session, closed["id"]) == "P3"
    assert _audit_count(admin_session, tpb.ACTION) == 2
    chain = a.get("/api/audit-logs").json()["chain"]
    assert chain["valid"]  # entries were appended to the tenant's hash chain

    again = tpb.run(apply=True)  # idempotent
    assert all("fix" not in t["counts"] for t in again["tenants"])

    back = tpb.rollback(done["run"])
    assert back["restored"] == 2 and back["skipped"] == []
    assert _prio(admin_session, bug["id"]) == "P3"
    assert a.get("/api/audit-logs").json()["chain"]["valid"]


def test_rollback_does_not_undo_a_later_human_change(tenant_a, admin_session):
    a = tenant_a["client"]
    _f, bug = _task(a)
    _force(admin_session, bug["id"], "P3")
    done = tpb.run(apply=True)
    a.patch(f"/api/tasks/{bug['id']}", json={"priority": "P5"})
    back = tpb.rollback(done["run"])
    assert back["restored"] == 0 and back["skipped"] == [bug["id"]]
    assert _prio(admin_session, bug["id"]) == "P5"
