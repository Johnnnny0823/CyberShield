"""SARIF 2.1.0 import (ADR-008). Lets teams bring results from any scanner without running it here."""

import json

from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.security import redact

LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
QUALITY_HINTS = ("style", "maintainability", "readability", "performance", "complexity", "naming", "lint")


def _severity(result: dict, rule: dict) -> str:
    props = {**(rule.get("properties") or {}), **(result.get("properties") or {})}
    sec = props.get("security-severity")
    try:
        score = float(sec)
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    except (TypeError, ValueError):
        level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
        return LEVEL_TO_SEV.get(level, "medium")


def _category(rule: dict) -> str:
    tags = [str(t).lower() for t in (rule.get("properties") or {}).get("tags", [])]
    if "security" in tags or any("cwe" in t for t in tags):
        return "security"
    if any(h in t for t in tags for h in QUALITY_HINTS):
        return "quality"
    return "security"


def parse_sarif(text: str, origin_tool: str = "sarif-import") -> AnalyzerResult:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError("不是有效的 JSON") from e
    if not isinstance(doc, dict) or not str(doc.get("version", "")).startswith("2.1"):
        raise ValueError("僅支援 SARIF 2.1.x")
    findings: list[FindingDraft] = []
    tools = []
    for run in doc.get("runs", [])[:20]:
        driver = (run.get("tool") or {}).get("driver") or {}
        tname = str(driver.get("name") or origin_tool)[:80]
        tver = str(driver.get("semanticVersion") or driver.get("version") or "unknown")[:80]
        tools.append(f"{tname} {tver}")
        rules = {r.get("id"): r for r in driver.get("rules", []) if isinstance(r, dict)}
        for res in run.get("results", [])[:5000]:
            rid = str(res.get("ruleId") or "unknown")[:80]
            rule = rules.get(rid, {})
            msg = redact(
                str((res.get("message") or {}).get("text") or rule.get("shortDescription", {}).get("text") or rid)
            )
            loc = (res.get("locations") or [{}])[0].get("physicalLocation") or {}
            uri = str((loc.get("artifactLocation") or {}).get("uri") or "")
            region = loc.get("region") or {}
            line = region.get("startLine") or 0
            snippet = str((region.get("snippet") or {}).get("text") or "")
            location = f"{uri}:{line}"
            rec = str((rule.get("help") or {}).get("text") or "依掃描工具說明修補並重新掃描驗證。")[:2000]
            findings.append(
                FindingDraft(
                    rule_id=rid,
                    title=f"[{tname}] {msg[:200]}",
                    description=msg,
                    recommendation=redact(rec),
                    severity=_severity(res, rule),
                    confidence="likely",
                    category=_category(rule),
                    evidence=[
                        EvidenceDraft(
                            "fact",
                            "sarif",
                            tname,
                            tver,
                            rid,
                            location,
                            f"{location}|{snippet}",
                            snippet or msg,
                            detail=f"imported from SARIF ({origin_tool})",
                        )
                    ],
                    location_key=f"{rid}|{location}",
                )
            )
    return AnalyzerResult(
        findings=findings,
        limitations=[
            "結果由外部工具產生並匯入；系統未重新執行該工具，正確性取決於來源工具與其版本。",
            "匯入結果視為「很可能」，修補後需重新掃描驗證。",
        ],
        meta={"tools": tools, "result_count": len(findings)},
    )
