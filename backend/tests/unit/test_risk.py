"""ADR-011/018 ranking rules."""

import pytest

from app.risk import RankInput, rank

pytestmark = pytest.mark.nodb


def key(**kw):
    return rank(RankInput(**kw))[0]


def test_critical_internet_asset_beats_same_finding_internal():
    assert key(severity="high", confidence="likely", exposure="internet", criticality=4) > key(
        severity="high", confidence="likely", exposure="internal", criticality=2
    )


def test_likely_critical_beats_confirmed_low():
    assert key(severity="critical", confidence="likely") > key(severity="low", confidence="confirmed")


def test_unknown_exposure_ranks_above_internal_and_is_flagged():
    k_unknown, reasons, _ = rank(RankInput(severity="medium", confidence="likely", exposure="unknown", criticality=2))
    assert k_unknown > key(severity="medium", confidence="likely", exposure="internal", criticality=2)
    assert any("未知" in r for r in reasons)


def test_known_exploited_and_low_confidence_adjustments():
    _, _, p1 = rank(
        RankInput(severity="high", confidence="likely", exposure="internet", criticality=4, known_exploited=True)
    )
    _, reasons, p_low = rank(RankInput(severity="high", confidence="possible"))
    assert p1 == "P1" and p_low == "P4" and any("待確認" in r for r in reasons)


def test_federation_flag_never_changes_priority_points():
    a = rank(RankInput(severity="high", confidence="likely"))
    b = rank(RankInput(severity="high", confidence="likely", federation_flag=True))
    assert a[2] == b[2] and a[0][:2] == b[0][:2]


def test_secret_detection_ignores_code_declarations_but_catches_literals():
    from app.security import contains_secret

    for code in (
        "password_hash: Mapped[str] = mapped_column(String(300))",
        "authorized: boolean;",
        "token = new_token()",
        'API_KEY = "${env:API_KEY}"',
        'password = "changeme"',
    ):
        assert "assignment" not in contains_secret(code), code
    assert "assignment" in contains_secret('db_password = "Xk9!mQ2vLp7"')
    assert "assignment" in contains_secret('"apiKey": "a8f3k29dk3m2"')
