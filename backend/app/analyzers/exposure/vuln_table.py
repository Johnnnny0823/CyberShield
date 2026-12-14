"""Vulnerability-list table (CSV) import (ADR-045).

Covers the list Taiwanese scan contracts commonly require (弱點名稱、弱點描述、設備名稱、IP/URL、Portname、風險等級、
修補建議). Column aliases for Nessus and older Greenbone/OpenVAS CSV exports come from public documentation only and
have not been checked against real exports; Greenbone 25 "Customizable CSV" (VT Name, numeric Severity) is not
supported and is rejected. Excel users save as CSV; both UTF-8 and Big5 (cp950) are accepted. The tool that produced the list is named by the user, because vendor lists rarely carry it.
"""

import csv
import io
import re

from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.analyzers.exposure.scope import Scope, location_of
from app.security import redact, sha256_hex

MAX_ROWS = 20_000  # per-cell size stays at the csv module default (131072 chars)

ALIASES = {
    "name": ("弱點名稱", "名稱", "弱點", "漏洞名稱", "name", "vulnerability", "plugin name", "nvt name", "title"),
    "host": ("ip/url", "ip", "主機", "主機ip", "設備ip", "ip位址", "host", "ip address", "url", "目標"),
    "port": ("portname", "port", "埠", "連接埠", "通訊埠"),
    "proto": ("protocol", "port protocol", "協定"),
    "severity": ("風險等級", "嚴重度", "風險", "等級", "risk", "severity", "threat"),
    "description": ("弱點描述", "描述", "說明", "description", "synopsis", "summary"),
    "recommendation": ("修補建議", "建議", "改善建議", "solution", "recommendation", "remediation"),
    "device": ("設備名稱", "主機名稱", "hostname", "device", "dns name"),
    "cve": ("cve", "cves", "cve編號"),
    "id": ("plugin id", "nvt oid", "弱點編號", "編號", "id"),
    "kind": ("類型", "分類", "type", "category"),
}
# Evidence semantics: what the row claims. Without a type column a row is treated as a vulnerability.
KINDS = {
    "弱點": "vulnerability",
    "漏洞": "vulnerability",
    "vulnerability": "vulnerability",
    "設定": "misconfiguration",
    "組態": "misconfiguration",
    "設定缺失": "misconfiguration",
    "misconfiguration": "misconfiguration",
    "configuration": "misconfiguration",
    "曝險": "exposure",
    "exposure": "exposure",
    "觀察": "observation",
    "observation": "observation",
}
SEVERITY = {
    "critical": "critical",
    "緊急": "critical",
    "嚴重": "critical",
    "極高": "critical",
    "high": "high",
    "高": "high",
    "高風險": "high",
    "medium": "medium",
    "中": "medium",
    "中風險": "medium",
    "low": "low",
    "低": "low",
    "低風險": "low",
    "info": "info",
    "informational": "info",
    "none": "info",
    "log": "info",
    "資訊": "info",
}


def _decode(data: bytes) -> str:
    for enc in ("utf-8-sig", "cp950"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError("無法辨識檔案編碼（請另存為 UTF-8 或 Big5 的 CSV）")


def _norm(h: str) -> str:
    return re.sub(r"[\s_（）()]", "", (h or "").strip().lower())


def _columns(header: list[str]) -> dict[str, int]:
    normed = [_norm(h) for h in header]
    cols: dict[str, int] = {}
    for field, names in ALIASES.items():
        for n in names:
            key = _norm(n)
            if key in normed and field not in cols:
                cols[field] = normed.index(key)
    return cols


def _host_from(cell: str) -> str:
    v = (cell or "").strip()
    m = re.match(r"^[a-z][a-z0-9+.-]*://(\[[^\]]+\]|[^/:?#]+)", v, re.IGNORECASE)
    if m:
        return m.group(1).strip("[]")
    return v.split("/")[0].strip()


def parse_vuln_table(data: bytes, scope: Scope, tool: str, tool_version: str = "") -> AnalyzerResult:
    text = _decode(data)
    try:
        rows = list(csv.reader(io.StringIO(text)))
    except csv.Error as e:
        raise ValueError(f"CSV 格式錯誤（{e}）") from e
    if not rows:
        raise ValueError("檔案沒有內容")
    cols = _columns(rows[0])
    missing = [f for f in ("name", "host", "severity") if f not in cols]
    if missing:
        label = {"name": "弱點名稱", "host": "IP/URL", "severity": "風險等級"}
        raise ValueError("缺少必要欄位：" + "、".join(label[m] for m in missing) + "（第一列需為欄位名稱）")
    if len(rows) - 1 > MAX_ROWS:
        raise ValueError(f"資料列超過上限 {MAX_ROWS}")

    def cell(r: list[str], f: str) -> str:
        i = cols.get(f)
        return r[i].strip() if i is not None and i < len(r) else ""

    merged: dict[str, FindingDraft] = {}
    hosts: list[str] = []
    out_of_scope: list[str] = []
    skipped_info = 0
    bad_rows = 0
    for r in rows[1:]:
        if not any(x.strip() for x in r):
            continue
        name, host_cell = cell(r, "name"), cell(r, "host")
        sev = SEVERITY.get(cell(r, "severity").lower())
        host = _host_from(host_cell)
        if not name or not host or sev is None:
            bad_rows += 1
            continue
        if sev == "info":
            skipped_info += 1
            continue
        if not scope.contains(host):  # the device-name column is free text and never widens the scope
            out_of_scope.append(host)
            continue
        hloc = location_of(host)
        if hloc not in hosts:
            hosts.append(hloc)
        port = cell(r, "port")
        port = port.split("/")[0].strip() if port else ""
        proto = (cell(r, "proto") or "tcp").lower()
        loc = location_of(host, f"{port}/{proto}" if port.isdigit() and port != "0" else "")
        rid = cell(r, "id") or "VULN-" + sha256_hex(name.lower())[:12]
        rid = rid[:80]
        key = f"{rid}|{tool}|{loc}"
        cve = cell(r, "cve")
        if key in merged:
            if cve and cve not in merged[key].description:
                merged[key].description += f"；{cve}"
            continue
        desc = redact(cell(r, "description") or name)[:4000]
        if cve:
            desc += f"（{cve}）"
        device = cell(r, "device")
        merged[key] = FindingDraft(
            rule_id=rid,
            title=f"[{tool}] {name[:180]}　{loc}" + (f"（{device[:60]}）" if device else ""),
            description=desc,
            recommendation=redact(cell(r, "recommendation") or "依報告或廠商建議修補，完成後請報告提供者複測。")[:4000],
            severity=sev,
            confidence="likely",
            category=KINDS.get(cell(r, "kind").lower(), "vulnerability"),
            evidence=[
                EvidenceDraft(
                    "fact",
                    "vuln_report",
                    tool[:80],
                    tool_version[:80] or "unknown",
                    rid,
                    loc,
                    "|".join(r),
                    f"{name[:200]} @ {loc}",
                    detail="由使用者匯入的弱點清單；系統沒有重新檢測。",
                )
            ],
            location_key=f"{tool}|{loc}",  # one finding per source: other sources never merge into it
        )
    return AnalyzerResult(
        findings=list(merged.values()),
        limitations=[
            "結果來自匯入的弱點清單；系統沒有重新檢測，正確性取決於報告提供者與其工具。",
            f"風險等級為「資訊」的 {skipped_info} 筆沒有匯入。" if skipped_info else "沒有略過資訊等級的項目。",
            "報告未列出的主機，不能據此判斷沒有弱點。",
            "清單未再列出某項時只會標記為「待確認」，因為無法得知該檢查項目在複測時確實執行；需人工確認後才結案。",
        ],
        meta={
            "tools": [f"{tool} {tool_version}".strip()],
            "format": "vuln_table",
            "columns": sorted(cols),
            "coverage": {"hosts": hosts, "ports": None},
            "out_of_scope_count": len(set(out_of_scope)),  # count only: third-party addresses are not kept
            "skipped_info": skipped_info,
            "bad_rows": bad_rows,
            "result_count": len(merged),
        },
        tool_status={tool[:80]: {"state": "ok", "version": tool_version or "unknown"}},
    )
