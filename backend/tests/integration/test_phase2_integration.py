"""P5 data flow: browser detection -> normalized event -> decision engine (rank, correlate) -> incident
intelligence (cited playbook) -> dashboard -> authorized secure aggregation. Raw content never enters the flow."""

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.main import create_app
from tests.conftest import login, make_user


def _token(client):
    return client.post("/api/device-tokens", json={"name": "lab chrome", "days": 7}).json()["token"]


def _report(token, site, rules, module="scamlens", counts=None):
    body = {"module": module, "site": site, "findings": [{"rule_id": r} for r in rules], "counts": counts or {}}
    r = TestClient(create_app()).post("/api/browser/events", json=body, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 201, r.text
    return r.json()["analysis_id"]


def test_browser_to_federation_flow(admin_engine, admin_session):
    clients = []
    for name in ("流程甲", "流程乙", "流程丙"):
        tid, _, email = make_user(admin_engine, name, data_origin="synthetic")
        admin_session.execute(text("UPDATE tenants SET federation_opt_in=true WHERE id=:t"), {"t": tid})
        admin_session.commit()
        c = login(email)
        tok = _token(c)
        # the same phishing domain is seen twice in each company (shared indicator -> correlation E1)
        _report(tok, "secure-login-microsoft.example", ["INTEL-DOMAIN-MATCH", "PAGE-BRAND-LOGIN"])
        _report(tok, "secure-login-microsoft.example", ["MSG-URGENCY"])
        _report(
            tok,
            "chatgpt.com",
            ["PRIV-SECRET", "PRIV-PII"],
            module="privacy_shield",
            counts={"github_token": 1, "tw_national_id": 1},
        )
        clients.append(c)

    c = clients[0]
    findings = c.get("/api/findings", params={"module": "browser"}).json()
    assert findings and all(f["status"] == "needs_confirmation" for f in findings)
    # decision engine: ranked, explainable
    top = c.get(f"/api/findings/{findings[0]['id']}").json()
    assert top["rank_reasons"][0].startswith("優先等級")
    # correlation: same indicator across two analyses -> candidate event
    assert any(e["basis"]["rule"] == "E1" for e in c.get("/api/events").json())
    # incident intelligence: cited playbook for the phishing finding
    phish = next(f for f in findings if f["rule_id"] == "PAGE-BRAND-LOGIN")
    pb = c.get(f"/api/findings/{phish['id']}/playbook").json()
    assert any(i["source"]["url"] for ph in pb["phases"] for i in ph["items"])
    # dashboard sees them
    assert c.get("/api/dashboard").json()["active_by_module"].get("browser", 0) == len(findings)
    # authorized aggregation: browser phishing/URL findings are counted; PII events are never shared
    rnd = c.post("/api/federation/rounds", json={"k_min": 3}).json()
    assert rnd["status"] == "published"
    assert rnd["totals"]["malicious_url"]["affected_companies"] == 3
    assert rnd["totals"]["credential_exposure"]["affected_companies"] == 3  # PRIV-SECRET counts
    # raw content never stored: no page text, no prompt, no token value anywhere in evidence
    dump = admin_session.execute(
        text("SELECT string_agg(redacted_excerpt || ' ' || detail || ' ' || location, ' ') FROM evidence")
    ).scalar()
    assert "ghp_" not in dump and "A123456789" not in dump
