"""Ordinal, explainable risk prioritization (ADR-011). No calibrated probabilities are claimed.

priority_points = severity(0..4)
                + 1 if internet-exposed asset
                + 1 if asset criticality == 4 (critical business asset)
                + 1 if known-exploited evidence (fixture KEV list or authorized feed)
                - 1 if confidence is 'possible' or 'unknown'
Tie-break (lexicographic): severity, confidence, known_exploited, exposure, criticality, federation flag.
'unknown' exposure ranks ABOVE 'internal' because unknown is not safe; it adds a needs-confirmation reason.
"""

from dataclasses import dataclass

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF = {"confirmed": 3, "likely": 2, "possible": 1, "unknown": 0}
EXPO = {"internet": 2, "unknown": 1, "internal": 0}
SEV_ZH = {"critical": "嚴重", "high": "高", "medium": "中", "low": "低", "info": "資訊"}
CONF_ZH = {"confirmed": "已確認", "likely": "很可能", "possible": "可能", "unknown": "未知"}


@dataclass(frozen=True)
class RankInput:
    severity: str
    confidence: str
    exposure: str = "unknown"  # of the related asset; unknown when no asset
    criticality: int = 0  # 0 = no asset linked
    known_exploited: bool = False
    federation_flag: bool = False


def priority_label(points: int) -> str:
    if points >= 5:
        return "P1"
    if points >= 4:
        return "P2"
    if points >= 3:
        return "P3"
    if points >= 2:
        return "P4"
    return "P5"


def priority_from_rank_key(rank_key: str | None) -> str:
    """P1–P5 for a stored rank_key, whose first two characters are the priority points (see rank()).

    Missing or malformed keys map to P5, the same fallback the findings API has always used. Single source for
    the findings list and remediation tasks so the two can never disagree.
    """
    head = (rank_key or "")[:2]
    return priority_label(int(head)) if head.isdigit() else "P5"


def rank(inp: RankInput) -> tuple[str, list[str], str]:
    """Returns (rank_key for DESC sorting, reasons in zh-TW, priority label)."""
    reasons = [f"嚴重度：{SEV_ZH[inp.severity]}（+{SEV[inp.severity]}）"]
    points = SEV[inp.severity]
    if inp.exposure == "internet":
        points += 1
        reasons.append("相關資產對外暴露（+1）")
    elif inp.exposure == "unknown":
        reasons.append("暴露程度未知，需確認（不視為安全）")
    if inp.criticality == 4:
        points += 1
        reasons.append("相關資產重要性最高（+1）")
    elif inp.criticality == 0:
        reasons.append("尚未關聯企業資產，影響範圍待確認")
    if inp.known_exploited:
        points += 1
        reasons.append("存在已知遭利用的證據（+1）")
    if inp.confidence in ("possible", "unknown"):
        points -= 1
        reasons.append(f"證據信心：{CONF_ZH[inp.confidence]}（−1，列入待確認）")
    else:
        reasons.append(f"證據信心：{CONF_ZH[inp.confidence]}")
    if inp.federation_flag:
        reasons.append("聯防統計關注（僅作參考，不提升信心；ADR-013）")
    points = max(points, 0)
    key = (
        f"{points:02d}{SEV[inp.severity]}{CONF[inp.confidence]}{int(inp.known_exploited)}"
        f"{EXPO.get(inp.exposure, 1)}{inp.criticality}{int(inp.federation_flag)}"
    )
    label = priority_label(points)
    reasons.insert(0, f"優先等級 {label}（序位點數 {points}）")
    return key, reasons, label
