"""P1-1 (UI_UX_REVIEW_2026-11-30): a remediation task's priority must equal its finding's priority.

`rank()` builds rank_key as two-digit priority points followed by tie-breakers (e.g. "04…"); the findings API
shows priority_label(points). priority_for() used to look for a "P<n>" prefix that rank_key never has, so every
task fell back to P3.
"""

import pytest

from app.models import Finding
from app.remediation import priority_for
from app.risk import RankInput, priority_label, rank

pytestmark = pytest.mark.nodb

# One RankInput per priority level, P1..P5 (points 5+, 4, 3, 2, 0-1).
CASES = [
    (
        "P1",
        RankInput(
            severity="critical", confidence="confirmed", exposure="internet", criticality=4, known_exploited=True
        ),
    ),
    ("P2", RankInput(severity="critical", confidence="likely")),
    ("P3", RankInput(severity="high", confidence="likely")),
    ("P4", RankInput(severity="medium", confidence="likely")),
    ("P5", RankInput(severity="info", confidence="possible")),
]


@pytest.mark.parametrize(("expected", "inp"), CASES, ids=[c[0] for c in CASES])
def test_task_priority_matches_finding_priority_for_every_level(expected, inp):
    key, _reasons, label = rank(inp)
    assert label == expected  # the ranking itself is unchanged
    assert priority_for(Finding(rank_key=key)) == expected


@pytest.mark.parametrize(("expected", "inp"), CASES, ids=[c[0] for c in CASES])
def test_shared_helper_matches_rank_label(expected, inp):
    from app.risk import priority_from_rank_key

    assert priority_from_rank_key(rank(inp)[0]) == expected


@pytest.mark.parametrize("points", range(0, 10))
def test_label_is_derived_from_the_two_digit_points_prefix(points):
    from app.risk import priority_from_rank_key

    assert priority_from_rank_key(f"{points:02d}3210") == priority_label(points)


@pytest.mark.parametrize("bad", ["", None, "x", "P2", "ab123", "-1000", "1x"])
def test_missing_or_invalid_rank_key_falls_back_like_the_findings_api(bad):
    # Same fallback the findings list uses, so task and finding never disagree.
    from app.risk import priority_from_rank_key

    assert priority_from_rank_key(bad) == "P5"
    assert priority_for(Finding(rank_key=bad)) == "P5"
