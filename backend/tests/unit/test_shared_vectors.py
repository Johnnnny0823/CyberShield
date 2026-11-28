"""H8 parity: the backend must satisfy the same vectors as the browser extension (extension/tests)."""

import json

import pytest

from app.analyzers.message_url import ParsedURL, analyze_message, analyze_url
from app.config import REPO_ROOT

pytestmark = pytest.mark.nodb
V = json.loads((REPO_ROOT / "fixtures" / "rules" / "test_vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", V["url"], ids=lambda c: c["input"])
def test_url_vectors(case):
    fs = analyze_url(case["input"], 0)[0]
    rules = {f.rule_id for f in fs}
    assert set(case["expect"]) <= rules, rules
    for sev in case.get("absent_severity", []):
        assert not [f for f in fs if f.severity == sev], [f.rule_id for f in fs]


@pytest.mark.parametrize("case", V["registered_domain"], ids=lambda c: c["input"])
def test_registered_domain_vectors(case):
    assert ParsedURL(case["input"]).registered == case["expect"]


@pytest.mark.parametrize("case", V["message"], ids=lambda c: c["input"][:20])
def test_message_vectors(case):
    rules = {f.rule_id for f in analyze_message(case["input"]).findings}
    assert set(case["expect"]) <= rules, rules
    if case.get("exact"):
        assert rules == set(case["expect"])
    for r in case.get("absent", []):
        assert r not in rules
