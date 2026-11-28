"""Common analyzer output (ADR-005). Analyzers are pure: text in, drafts out. No I/O, no network."""

from dataclasses import dataclass, field


@dataclass
class EvidenceDraft:
    observation: str  # fact | inference | unknown
    source_type: str  # message | url | skill_file | mcp_config | mcp_tool | code | dependency | intel | sarif
    tool: str
    tool_version: str
    rule_id: str
    location: str
    content: str  # raw matched content: hashed, never stored as-is
    excerpt: str  # will be redacted again before storage
    detail: str = ""
    data_origin: str | None = None  # override (e.g. "fixture" for fixture intel hits)


@dataclass
class FindingDraft:
    rule_id: str
    title: str
    description: str
    recommendation: str
    severity: str
    confidence: str
    evidence: list[EvidenceDraft]
    category: str = "security"
    indicators: list[tuple[str, str]] = field(default_factory=list)
    location_key: str = ""  # used for fingerprinting
    known_exploited: bool = False


@dataclass
class AnalyzerResult:
    findings: list[FindingDraft]
    limitations: list[str]
    meta: dict = field(default_factory=dict)
    tool_status: dict = field(default_factory=dict)


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def overall_level(findings: list[FindingDraft]) -> str:
    """Highest severity, or 'no_known_indicator' — explicitly NOT 'safe'."""
    if not findings:
        return "no_known_indicator"
    return max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity
