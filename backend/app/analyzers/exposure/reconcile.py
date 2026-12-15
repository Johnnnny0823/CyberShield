"""Finding reconciliation between reports of the SAME source (ADR-045 review).

Exact identity is the fingerprint (rule id + location). When two reports describe the same item with different
fields — a missing port, a renamed vulnerability, a host given once as IP and once as hostname, an nmap service
re-classified — the fingerprint differs. Guessing "same" would silently merge different problems; guessing
"different" creates a false new finding and lets the old one look fixed. So possible matches are only flagged:
the new item is held for human confirmation and the old item is excluded from any absence-based verdict.
"""

import ipaddress
import re
from dataclasses import dataclass
from difflib import SequenceMatcher

from app.analyzers.exposure.scope import split_location

NAME_SIMILARITY = 0.75  # fixed before looking at walkthrough data; tune only with real reports


@dataclass(frozen=True)
class Item:
    key: str  # caller's handle (fingerprint or draft index)
    rule_id: str
    location: str  # canonical evidence location: host[:port/proto]
    name: str
    source_type: str  # exposure_scan | vuln_report


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _norm(name: str) -> str:
    return re.sub(r"[\s\W_]+", "", (name or "").lower())


def _host_relation(a: str, b: str) -> str:
    if a == b:
        return "same"
    if _is_ip(a) != _is_ip(b):
        return "uncertain"  # an IP and a hostname: may be the same machine, cannot tell without DNS history
    return "different"


def possible_match(old: Item, new: Item) -> str | None:
    """Reason text when `new` may describe the same item as `old` (same source assumed), else None."""
    if old.source_type != new.source_type:
        return None
    oh, op = split_location(old.location)
    nh, np_ = split_location(new.location)
    hosts = _host_relation(oh, nh)
    if hosts == "different":
        return None
    if old.source_type == "exposure_scan":
        if hosts == "same" and op == np_ and op and old.rule_id != new.rule_id:
            return "同一主機與連接埠的服務辨識結果改變"
        return None
    ports_ok = op == np_ or not op or not np_
    if not ports_ok:
        return None
    same_id = old.rule_id == new.rule_id and not old.rule_id.startswith("VULN-")
    similar = SequenceMatcher(None, _norm(old.name), _norm(new.name)).ratio() >= NAME_SIMILARITY
    if not (same_id or similar):
        return None
    reasons = []
    if op != np_:
        reasons.append("其中一份報告缺少連接埠")
    if hosts == "uncertain":
        reasons.append("主機一份以 IP、一份以主機名稱表示")
    if old.rule_id != new.rule_id:
        reasons.append("弱點名稱或編號不同但相似")
    return "；".join(reasons) or "欄位不一致"


def reconcile(old: list[Item], new: list[Item]) -> dict[str, list[tuple[str, str]]]:
    """new.key -> [(old.key, reason)] for unmatched new items that may continue an unmatched old item."""
    out: dict[str, list[tuple[str, str]]] = {}
    for n in new:
        for o in old:
            reason = possible_match(o, n)
            if reason:
                out.setdefault(n.key, []).append((o.key, reason))
    return out
