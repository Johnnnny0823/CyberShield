"""nmap XML (`-oX`) import (ADR-045). Parses a report the user already produced; never runs nmap."""

import re
import xml.etree.ElementTree as ET

from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.analyzers.exposure.scope import Scope, location_of, parse_port_ranges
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
    out_of_scope: list[str] = []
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
        covered_hosts.append(location_of(host))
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
    return AnalyzerResult(
        findings=findings,
        limitations=[
            "結果來自匯入的 nmap 報告；系統沒有執行掃描，正確性取決於掃描的時間、位置與參數。",
            "只列出報告中狀態為 open 的連接埠；filtered／closed 不列為發現事項。",
            "「有服務回應」不等於「有漏洞」。嚴重度是依服務類型的預設排序，請確認實際用途。",
            "nmap 的服務曝險證據不能證明特定弱點（CVE）已修補或仍存在。",
            "報告未涵蓋的主機或連接埠，不能據此判斷已關閉。",
        ],
        meta={
            "tools": [f"{TOOL} {version}"],
            "format": "nmap_xml",
            "scan_started": started,
            "scan_start_epoch": int(root.get("start")) if (root.get("start") or "").isdigit() else None,
            "coverage": {"hosts": covered_hosts, "ports": ports or None},
            "out_of_scope_count": len(out_of_scope),  # count only: third-party addresses are not kept
            "result_count": len(findings),
        },
        tool_status={TOOL: {"state": "ok", "version": version}},
    )
