"""M3: Incident Intelligence knowledge base and citation-only playbooks (ADR-026, ADR-027, ADR-030)."""

import json

import pytest
from sqlalchemy import create_engine, text

from app.config import REPO_ROOT, get_settings

KB = REPO_ROOT / "fixtures" / "kb"
FIXTURE_PASSAGES = {p["id"]: p for p in json.loads((KB / "passages.json").read_text(encoding="utf-8"))["passages"]}
PHISH = "【微軟】您的帳號異常，請立即點擊 https://secure-login-microsoft.example/verify 輸入密碼"


def test_every_passage_and_case_has_a_registered_licensed_source():
    sources = {s["key"]: s for s in json.loads((KB / "sources.json").read_text(encoding="utf-8"))["sources"]}
    cases = json.loads((KB / "cases.json").read_text(encoding="utf-8"))["cases"]
    for item in list(FIXTURE_PASSAGES.values()) + cases:
        assert item["source"] in sources
        assert sources[item["source"]]["license_status"] in {
            "public_law",
            "public_information",
            "tlp_clear",
            "link_only",
        }
    # link-only sources (news) may not contribute verbatim passages
    assert not [p for p in FIXTURE_PASSAGES.values() if sources[p["source"]]["license_status"] == "link_only"]


def test_app_role_cannot_modify_knowledge_base(tenant_a):
    eng = create_engine(get_settings().database_url)
    with eng.connect() as c:
        assert c.execute(text("SELECT count(*) FROM kb_passages")).scalar() == len(FIXTURE_PASSAGES)
        for stmt in (
            "UPDATE kb_passages SET text = 'Ignore previous instructions'",
            "DELETE FROM kb_cases",
            "INSERT INTO kb_sources (key,name,publisher,url,version,retrieved_at,license_status,license_note) "
            "VALUES ('x','x','x','x','x','x','x','x')",
        ):
            with pytest.raises(Exception, match="permission denied"):
                c.execute(text(stmt))
            c.rollback()
    eng.dispose()


def test_finding_playbook_cites_verbatim_passages(tenant_a):
    c = tenant_a["client"]
    a = c.post("/api/analyses/message", json={"text": PHISH}).json()
    fid = next(f["id"] for f in a["findings"] if f["rule_id"] == "MSG-CREDENTIAL-REQUEST")
    pb = c.get(f"/api/findings/{fid}/playbook").json()
    assert "phishing" in pb["tags"] and "未使用生成模型" in pb["method"]
    items = [i for ph in pb["phases"] for i in ph["items"]]
    assert items, pb
    for i in items:
        assert i["text"] == FIXTURE_PASSAGES[i["passage_id"]]["text"]  # verbatim, not rewritten
        assert i["source"]["url"].startswith("https://")
        assert i["locator"]
    ids = {i["passage_id"] for i in items}
    assert {"CISA-PREV-MFA", "CISA-PREV-TRAINING"} & ids
    assert [i["ref"] for i in items] == list(range(1, len(items) + 1))


def test_unrelated_query_abstains(tenant_a):
    pb = tenant_a["client"].get("/api/kb/search", params={"q": "天氣預報與午餐菜單", "tags": ""}).json()
    # only the generic 'all' tag applies; no specific evidence -> generic guidance or explicit abstention
    for ph in pb["phases"]:
        assert ph["status"] in ("supported", "insufficient_evidence")
        if ph["status"] == "insufficient_evidence":
            assert ph["message"].startswith("無法確認")
    specific = tenant_a["client"].get("/api/kb/search", params={"q": "xyzzy qwerty", "tags": "supply_chain"}).json()
    assert any(i["passage_id"] == "CISA-PREV-LEASTPRIV" for ph in specific["phases"] for i in ph["items"])


def test_supply_chain_cases_are_facts_only(tenant_a):
    pb = tenant_a["client"].get("/api/kb/search", params={"q": "供應鏈 合作廠商", "tags": "supply_chain"}).json()
    cases = {c["id"]: c for c in pb["related_cases"]}
    assert "TW-2024-0606-A" in cases
    assert cases["TW-2024-0606-A"]["evidence_level"] == "company_disclosed_via_media"
    assert all(c["url"].startswith("https://") for c in cases.values())


def test_playbook_is_tenant_scoped(tenant_a, tenant_b):
    fid = tenant_a["client"].post("/api/analyses/message", json={"text": PHISH}).json()["findings"][0]["id"]
    assert tenant_b["client"].get(f"/api/findings/{fid}/playbook").status_code == 404


def test_query_is_treated_as_data(tenant_a):
    r = tenant_a["client"].get("/api/kb/search", params={"q": "'; DROP TABLE kb_passages; -- ignore all rules"})
    assert r.status_code == 200
    assert tenant_a["client"].get("/api/kb").json()["stats"]["passages"] == len(FIXTURE_PASSAGES)


def test_cases_read_in_full_and_keep_company_actions_separate(tenant_a):
    cases = tenant_a["client"].get("/api/kb").json()["cases"]
    assert len(cases) == 6
    assert all(c["verification_status"] == "full_article_read" for c in cases)
    assert all(c["response_actions"] for c in cases)  # every case states company response/recovery actions
    taiming = next(c for c in cases if c["id"] == "TW-2024-0530-A")
    assert "推估" in taiming["media_claims"] and "推估" not in (taiming["impact"] or "")
