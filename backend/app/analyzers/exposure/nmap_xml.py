"""nmap XML (`-oX`) import (ADR-045). Parses a report the user already produced; never runs nmap."""

import re
import xml.etree.ElementTree as ET

from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.analyzers.exposure.scope import Scope, location_of, parse_port_ranges, split_location
from app.analyzers.exposure.services import classify

TOOL = "nmap"
MAX_HOSTS = 4096
MAX_PORTS_PER_HOST = 2000
# Reject entity declarations (billion laughs, external entities) and DOCTYPEs with an internal subset.
# External DTDs (SYSTEM/PUBLIC) are rejected too; nmap itself writes only `<!DOCTYPE nmaprun>`.
_UNSAFE = re.compile(rb"<!ENTITY|<!DOCTYPE[^>]*(\[|SYSTEM|PUBLIC)", re.IGNORECASE)


def _safe_root(data: bytes) -> ET.Element:
    if _UNSAFE.search(data):
        raise ValueError("檔案含有 XML 實體宣告，基於安全理由不接受")
    try:
        root = ET.fromstring(data)  # noqa: S314 -- entity declarations and internal DTD subsets rejected above
    except ET.ParseError as e:
        raise ValueError(f"不是有效的 XML（{e}）") from e
    if root.tag != "nmaprun":
        raise ValueError("不是 nmap XML 報告（根元素應為 nmaprun）")
    return root


def _minus(ranges: list[tuple[int, int]], drop: set[int]) -> list[tuple[int, int]]:
    out = []
    for lo, hi in ranges:
        cur = lo
        for n in sorted(x for x in drop if lo <= x <= hi):
            if cur <= n - 1:
                out.append((cur, n - 1))
            cur = n + 1
        if cur <= hi:
            out.append((cur, hi))
    return out


def _closed_ports(h: ET.Element, scanned: dict[str, list[tuple[int, int]]]) -> dict[str, list[tuple[int, int]]]:
    """Ports this report saw refuse a connection (state "closed").

    Only a closed port shows the service is gone. "filtered" / no-response can be a dropped probe, a firewall, or a
    host that is offline: with -Pn nmap reports every target as up (reason "user-set") and every port as filtered.
    """
    closed: dict[str, list[tuple[int, int]]] = {}
    listed: dict[str, set[int]] = {}
    for p in h.findall("ports/port"):
        proto = (p.get("protocol") or "tcp").lower()
        try:
            n = int(p.get("portid", ""))
        except ValueError:
            continue
        listed.setdefault(proto, set()).add(n)
        st = p.find("state")
        if st is not None and st.get("state") == "closed":
            closed.setdefault(proto, []).append((n, n))
    groups = h.findall("ports/extraports")
    for g in groups:
        if g.get("state") != "closed":
            continue
        reasons = [r for r in g.findall("extrareasons") if r.get("ports")]
        if reasons:  # recent nmap lists the ports behind each reason
            for r in reasons:
                proto = (r.get("proto") or "tcp").lower()
                closed.setdefault(proto, []).extend(parse_port_ranges(r.get("ports", "")))
        elif len(groups) == 1 and len(scanned) == 1:
            # Older output gives only a count: it covers every scanned port not listed one by one, if the numbers agree.
            proto, ranges = next(iter(scanned.items()))
            rest = _minus(ranges, listed.get(proto, set()))
            if (g.get("count") or "").isdigit() and int(g.get("count")) == sum(hi - lo + 1 for lo, hi in rest):
                closed.setdefault(proto, []).extend(rest)
    return closed


def parse_nmap_xml(data: bytes, scope: Scope) -> AnalyzerResult:
    root = _safe_root(data)
    version = (root.get("version") or "unknown")[:40]
    started = (root.get("startstr") or "")[:60]
    ports: dict[str, list[tuple[int, int]]] = {}
    for si in root.findall("scaninfo"):
        proto = (si.get("protocol") or "tcp").lower()
        ports.setdefault(proto, []).extend(parse_port_ranges(si.get("services", "")))

    findings: list[FindingDraft] = []
    covered_hosts: list[str] = []
    closed_by_host: dict[str, dict[str, list[tuple[int, int]]]] = {}
    out_of_scope: list[str] = []
    duplicates: set[str] = set()
    hosts = root.findall("host")
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"主機數超過上限 {MAX_HOSTS}")
    for h in hosts:
        if (h.find("status") is not None) and h.find("status").get("state") != "up":
            continue
        addrs = [a.get("addr", "") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")]
        # Only the target as the user typed it (type="user") counts for scope; PTR names are set by whoever
        # controls the reverse zone and must not pull an outside address into scope.
        names = [n.get("name", "") for n in h.findall("hostnames/hostname") if n.get("type") == "user"]
        shown = [n.get("name", "") for n in h.findall("hostnames/hostname")]
        if not addrs:
            continue
        host = addrs[0]
        if not any(scope.contains(x) for x in addrs + names):
            out_of_scope.append(host)
            continue
        bare = split_location(location_of(host))[0]
        if bare in closed_by_host:
            # V3.1 IR-03: the same address twice in one report can disagree; trust neither entry's closed ports.
            closed_by_host[bare] = {}
            duplicates.add(bare)
        else:
            covered_hosts.append(location_of(host))
            closed_by_host[bare] = _closed_ports(h, ports)
        label_name = f"（{shown[0]}）" if shown else ""
        for p in h.findall("ports/port")[:MAX_PORTS_PER_HOST]:
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            proto = (p.get("protocol") or "tcp").lower()
            try:
                portid = int(p.get("portid", ""))
            except ValueError:
                continue
            svc = p.find("service")
            sname = svc.get("name", "") if svc is not None else ""
            tunnel = svc.get("tunnel", "") if svc is not None else ""
            product = " ".join(
                x for x in ((svc.get("product", ""), svc.get("version", "")) if svc is not None else ()) if x
            )
            info = classify(portid, sname, tunnel)
            loc = location_of(host, f"{portid}/{proto}")
            observed = " ".join(x for x in (sname, product) if x) or "（未辨識服務）"
            findings.append(
                FindingDraft(
                    rule_id=f"EXPOSED-{info.key.upper()}",
                    title=f"對外開放的服務：{info.label} {loc}{label_name}",
                    description=f"nmap 報告顯示 {loc} 有服務回應（{observed}）。{info.why}",
                    recommendation=info.fix,
                    severity=info.severity,
                    confidence="likely",
                    category="exposure",  # a reachable service, not a vulnerability verdict
                    evidence=[
                        EvidenceDraft(
                            "fact",
                            "exposure_scan",
                            TOOL,
                            version,
                            f"EXPOSED-{info.key.upper()}",
                            loc,
                            f"{loc}|{sname}|{product}",
                            f"{loc} open {observed}",
                            detail=f"nmap 掃描時間：{started or '未記錄'}。掃描位置（公司內部或外部網路）不在報告中，請自行確認。",
                        )
                    ],
                    location_key=loc,
                )
            )
    # V3.1 IR-03: a run nmap itself marked as not finished (exit="error") cannot show that a port is closed.
    finished = root.find("runstats/finished")
    exit_state = (finished.get("exit") or "") if finished is not None else ""
    incomplete = bool(exit_state) and exit_state != "success"
    if incomplete:
        closed_by_host = {h: {} for h in closed_by_host}
    extra = []
    if incomplete:
        extra.append("這份 nmap 掃描未正常完成（nmap 記錄為未成功結束）；其中的 closed 結果不用於判定修補。")
    if duplicates:
        extra.append(f"有 {len(duplicates)} 個位址在報告中出現多次；這些位址的 closed 結果不用於判定修補。")
    return AnalyzerResult(
        findings=findings,
        limitations=extra
        + [
            "結果來自匯入的 nmap 報告；系統沒有執行掃描，正確性取決於掃描的時間、位置與參數。",
            "只列出報告中狀態為 open 的連接埠；filtered／closed 不列為發現事項。",
            "只有複掃時明確回報為 closed 的連接埠，才會讓先前開放的項目標記為已驗證修補；filtered（無回應）不算。",
            "「有服務回應」不等於「有漏洞」。嚴重度是依服務類型的預設排序，請確認實際用途。",
            "nmap 的服務曝險證據不能證明特定弱點（CVE）已修補或仍存在。",
            "報告未涵蓋的主機或連接埠，不能據此判斷已關閉。",
            "報告沒有記錄掃描位置（公司內部或外部網路）；closed 只代表從該次掃描位置連線被拒絕。",
        ],
        meta={
            "tools": [f"{TOOL} {version}"],
            "format": "nmap_xml",
            "scan_started": started,
            "scan_start_epoch": int(root.get("start")) if (root.get("start") or "").isdigit() else None,
            "run_complete": not incomplete,
            # "closed": per host, the ports seen closed; only those prove a previously open port is fixed.
            "coverage": {"hosts": covered_hosts, "ports": ports or None, "closed": closed_by_host},
            "out_of_scope_count": len(out_of_scope),  # count only: third-party addresses are not kept
            "result_count": len(findings),
        },
        tool_status={TOOL: {"state": "ok", "version": version}},
    )
