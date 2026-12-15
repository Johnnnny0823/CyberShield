"""Persist analyzer output as Analysis + Finding + Evidence + Indicator + GraphEdge (ADR-005/006)."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.analyzers import mcp_audit as _mcp
from app.analyzers import skill_audit as _skill
from app.analyzers.base import AnalyzerResult, FindingDraft, overall_level
from app.analyzers.exposure.reconcile import Item, reconcile
from app.analyzers.exposure.scope import closed_port_observed, host_covered
from app.intel import get_intel
from app.models import Analysis, Asset, Evidence, Finding, GraphEdge, Indicator, now
from app.remediation import on_regression, on_rescan_absent, on_rescan_present
from app.risk import RankInput, rank
from app.security import excerpt as make_excerpt
from app.security import redact, sha256_hex

BUILTIN_TOOL = {"skill_audit": _skill.TOOL, "mcp_audit": _mcp.TOOL}
# Evidence type each exposure report format produces (ADR-045, V3.1 IR-01).
EXPOSURE_EVIDENCE = {"nmap_xml": "exposure_scan", "vuln_table": "vuln_report"}


def fingerprint(tenant_id, module: str, d: FindingDraft, asset_id) -> str:
    return sha256_hex(f"{tenant_id}|{module}|{d.rule_id}|{d.location_key}|{asset_id or ''}")


def apply_rank(finding: Finding, asset: Asset | None, known_exploited: bool) -> None:
    key, reasons, _ = rank(
        RankInput(
            severity=finding.severity,
            confidence=finding.confidence,
            exposure=asset.exposure if asset else "unknown",
            criticality=asset.criticality if asset else 0,
            known_exploited=known_exploited,
            federation_flag=finding.federation_flag,
        )
    )
    finding.rank_key, finding.rank_reasons = key, reasons


def is_known_exploited(finding: Finding) -> bool:
    return any(e.source_type == "kev" for e in finding.evidence)


def add_edge(db: Session, tenant_id, src_type, src_id, dst_type, dst_id, relation, observation, evidence_id=None):
    exists = db.scalar(
        select(GraphEdge.id).where(
            GraphEdge.tenant_id == tenant_id,
            GraphEdge.src_type == src_type,
            GraphEdge.src_id == str(src_id),
            GraphEdge.dst_type == dst_type,
            GraphEdge.dst_id == str(dst_id),
            GraphEdge.relation == relation,
        )
    )
    if exists is None:
        db.add(
            GraphEdge(
                tenant_id=tenant_id,
                src_type=src_type,
                src_id=str(src_id),
                dst_type=dst_type,
                dst_id=str(dst_id),
                relation=relation,
                observation=observation,
                evidence_id=evidence_id,
            )
        )


def upsert_indicator(db: Session, tenant_id, itype: str, value: str) -> Indicator:
    ind = db.scalar(
        select(Indicator).where(Indicator.tenant_id == tenant_id, Indicator.type == itype, Indicator.value == value)
    )
    if ind is None:
        ind = Indicator(tenant_id=tenant_id, type=itype, value=value)
        db.add(ind)
        db.flush()
    else:
        ind.last_seen = now()
    return ind


def persist(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID | None,
    kind: str,
    module: str,
    title: str,
    input_bytes: bytes,
    result: AnalyzerResult,
    asset: Asset | None,
    data_origin: str,
    analysis: Analysis | None = None,
) -> Analysis:
    if analysis is None:
        analysis = Analysis(
            tenant_id=tenant_id,
            kind=kind,
            asset_id=asset.id if asset else None,
            title=title[:300],
            input_sha256=sha256_hex(input_bytes),
            created_by=user_id,
            data_origin=data_origin,
        )
        db.add(analysis)
        db.flush()
    analysis.input_meta = {**(analysis.input_meta or {}), **result.meta}
    analysis.summary = {
        "level": overall_level(result.findings),
        "finding_count": len(result.findings),
        "limitations": result.limitations,
        "tool_status": result.tool_status,
    }
    # Re-scan of the same asset (code scans): do not duplicate still-present findings, and mark findings
    # that are no longer observed as remediated — only when the tool that produced them ran OK this time.
    # ADR-037: Skill and MCP audits of the same asset are rescans too (their analyzer always runs completely).
    rescan = asset is not None and (
        (module == "code_scan" and kind == "code_scan")
        or (module in ("skill_audit", "mcp_audit") and kind == module.split("_")[0])
        # ADR-045: an imported exposure/vulnerability report is a rescan only where it covered the location
        or (module == "exposure" and kind == "exposure_import")
    )
    prior: dict[str, Finding] = {}
    if rescan:
        prior = {
            f.fingerprint: f
            for f in db.scalars(
                select(Finding)
                .options(selectinload(Finding.evidence))
                .where(
                    Finding.tenant_id == tenant_id,
                    Finding.asset_id == asset.id,
                    Finding.source_module == module,
                    Finding.analysis_id != analysis.id,
                    # decided findings are included so a rescan does not duplicate them (they keep their decision)
                    Finding.status.in_(("open", "needs_confirmation", "remediated", "accepted_risk", "false_positive")),
                )
            ).all()
        }
    held: set[str] = set()  # prior fingerprints that may continue in a renamed/re-keyed item: no absence verdict
    pending_new: dict[int, list[tuple[str, str]]] = {}
    if rescan and module == "exposure":
        prior, pending_new, held = _exposure_reconcile(tenant_id, asset, result, prior)
    seen: set[str] = set()
    for idx, d in enumerate(result.findings):
        fp = fingerprint(tenant_id, module, d, asset.id if asset else None)
        if fp in prior:
            existing = prior[fp]
            seen.add(fp)
            if existing.status == "remediated":
                on_regression(db, existing, analysis.id)  # fixed earlier, observed again: reopen, no duplicate
            elif existing.status in ("accepted_risk", "false_positive"):
                pass  # still observed, as expected after the decision; expiry (ADR-041) or reopen handles review
            else:
                on_rescan_present(db, existing, analysis.id)
            existing.analysis_id = analysis.id
            existing.updated_at = now()
            add_edge(db, tenant_id, "analysis", analysis.id, "finding", existing.id, "reobserved", "fact")
            continue
        f = Finding(
            tenant_id=tenant_id,
            analysis_id=analysis.id,
            asset_id=asset.id if asset else None,
            source_module=module,
            category=d.category,
            rule_id=d.rule_id,
            title=d.title[:300],
            description=redact(d.description),
            recommendation=d.recommendation,
            severity=d.severity,
            confidence=d.confidence,
            exposure=asset.exposure if asset else "unknown",
            status="needs_confirmation" if d.confidence in ("possible", "unknown") or idx in pending_new else "open",
            fingerprint=fp,
            data_origin=data_origin,
        )
        for e in d.evidence:
            f.evidence.append(
                Evidence(
                    tenant_id=tenant_id,
                    observation=e.observation,
                    source_type=e.source_type,
                    tool=e.tool,
                    tool_version=e.tool_version,
                    rule_id=e.rule_id,
                    location=redact(e.location)[:2000],
                    content_sha256=sha256_hex(e.content),
                    redacted_excerpt=make_excerpt(e.excerpt, 0, len(e.excerpt)),
                    detail=redact(e.detail),
                    data_origin=e.data_origin or data_origin,
                )
            )
        intel = get_intel()
        if d.rule_id in intel.known_exploited:
            # Known-exploited signal from the LOCAL FIXTURE list (stand-in for e.g. a KEV feed); labelled as such.
            f.evidence.append(
                Evidence(
                    tenant_id=tenant_id,
                    observation="fact",
                    source_type="kev",
                    tool=intel.name,
                    tool_version=intel.version,
                    rule_id=d.rule_id,
                    location="known_exploited_rules",
                    content_sha256=sha256_hex(f"kev|{d.rule_id}"),
                    redacted_excerpt=f"{d.rule_id} 列於本地 fixture 的已知遭利用清單",
                    detail="本地測試情資（fixture），非真實 KEV 來源",
                    data_origin="fixture",
                )
            )
        for old_fp, reason in pending_new.get(idx, []):
            f.evidence.append(
                Evidence(
                    tenant_id=tenant_id,
                    observation="inference",
                    source_type="reconcile",
                    tool="cybershield-reconcile",
                    tool_version="0.1.0",
                    rule_id=d.rule_id,
                    location=f"finding:{prior[old_fp].id}",
                    content_sha256=sha256_hex(f"{analysis.id}|{fp}|{old_fp}"),
                    redacted_excerpt=f"可能與既有發現事項相同（{reason}），請人工確認是否為同一項",
                    detail=f"既有項目：{prior[old_fp].title[:200]}",
                    data_origin=data_origin,
                )
            )
        db.add(f)
        db.flush()
        for old_fp, _ in pending_new.get(idx, []):
            add_edge(db, tenant_id, "finding", f.id, "finding", prior[old_fp].id, "possible_match", "inference")
            add_edge(
                db, tenant_id, "analysis", analysis.id, "finding", prior[old_fp].id, "reconcile_pending", "inference"
            )
        apply_rank(f, asset, d.known_exploited or is_known_exploited(f))
        add_edge(db, tenant_id, "analysis", analysis.id, "finding", f.id, "produced", "fact")
        if asset:
            add_edge(db, tenant_id, "finding", f.id, "asset", asset.id, "affects", "fact")
        for itype, value in d.indicators:
            ind = upsert_indicator(db, tenant_id, itype, value)
            add_edge(
                db,
                tenant_id,
                "finding",
                f.id,
                "indicator",
                ind.id,
                "mentions",
                "fact",
                f.evidence[0].id if f.evidence else None,
            )
    if rescan:
        ok_tools = {name for name, st in (result.tool_status or {}).items() if st.get("state") == "ok"}
        if module in BUILTIN_TOOL:
            ok_tools.add(BUILTIN_TOOL[module])
        for fp, f in prior.items():
            tools = {e.tool for e in f.evidence}
            if (
                fp in seen
                or f.status != "open"
                and f.status != "needs_confirmation"
                or not tools
                or not tools <= ok_tools
            ):
                continue
            if module == "exposure":
                # V3.1 IR-01: only evidence of the SAME format as the new report is compared, never by name alone.
                # nmap XML -> an open port is fixed only where this report saw it closed; a vendor list -> "pending".
                cov = result.meta.get("coverage")
                kind = EXPOSURE_EVIDENCE.get(result.meta.get("format"))
                evs = [e for e in f.evidence if e.source_type in EXPOSURE_EVIDENCE.values()]
                if fp in held or not kind or not evs or any(e.source_type != kind for e in evs):
                    continue  # a possibly re-keyed item, or evidence of another format: proves nothing
                if kind == "vuln_report":
                    if any(host_covered(cov, e.location) for e in evs):
                        _absent_unconfirmed(db, tenant_id, analysis, f, fp, tools, data_origin)
                    continue  # absence outside the list's coverage proves nothing
                if not any(closed_port_observed(cov, e.location) for e in evs):
                    continue  # not seen closed (filtered, no response, offline, not scanned): unknown
            f.status = "remediated"
            f.evidence.append(
                Evidence(
                    tenant_id=tenant_id,
                    observation="fact",
                    source_type="rescan",
                    tool="cybershield-rescan",
                    tool_version="0.1.0",
                    rule_id=f.rule_id,
                    location=f"analysis:{analysis.id}",
                    content_sha256=sha256_hex(f"{analysis.id}|{fp}"),
                    redacted_excerpt=(
                        f"新匯入的 nmap 報告回報此連接埠為 closed（連線被拒絕）（工具：{', '.join(sorted(tools))}）"
                        if module == "exposure"
                        else f"重新掃描未再偵測到此項（工具：{', '.join(sorted(tools))} 本次正常執行）"
                    ),
                    detail=(
                        f"只代表該次掃描（掃描時間：{result.meta.get('scan_started') or '未記錄'}；掃描位置：報告未記錄）"
                        "時此連接埠拒絕連線；不能證明底層弱點已修補、主機整體安全，或從其他網路位置也無法連線。"
                        "建議人工確認修補內容。"
                        if module == "exposure"
                        else "依重新掃描自動標記為已修補；建議人工確認修補內容。"
                    ),
                    data_origin=data_origin,
                )
            )
            add_edge(db, tenant_id, "analysis", analysis.id, "finding", f.id, "verified_absent", "fact")
            on_rescan_absent(db, f, analysis.id, closed_port=module == "exposure")
    db.flush()
    from app.correlation import correlate  # local import: correlation depends on this module

    correlate(db, tenant_id)
    return analysis


def _exposure_reconcile(tenant_id, asset, result: AnalyzerResult, prior: dict[str, Finding]):
    """ADR-045 review: same-source prior only; flag possible matches between unmatched old and new items."""
    tools = set(result.tool_status or {})
    prior = {fp: f for fp, f in prior.items() if {e.tool for e in f.evidence} & tools}
    new_fps = [fingerprint(tenant_id, "exposure", d, asset.id) for d in result.findings]

    def item(key, rule_id, title, evidence) -> Item | None:
        ev = next((e for e in evidence if e.source_type in ("exposure_scan", "vuln_report")), None)
        if ev is None:
            return None
        name = title.split("] ", 1)[-1].split("\u3000", 1)[0]  # vuln title: "[source] name<ideographic space>loc"
        return Item(key, rule_id, ev.location, name, ev.source_type)

    current = set(new_fps)
    old = [item(fp, f.rule_id, f.title, f.evidence) for fp, f in prior.items() if fp not in current]
    new = [
        item(str(i), d.rule_id, d.title, d.evidence) for i, d in enumerate(result.findings) if new_fps[i] not in prior
    ]
    matches = reconcile([o for o in old if o], [n for n in new if n])
    pending = {int(k): v for k, v in matches.items()}
    held = {old_fp for v in matches.values() for old_fp, _ in v}
    return prior, pending, held


def _absent_unconfirmed(db: Session, tenant_id, analysis: Analysis, f: Finding, fp: str, tools, data_origin) -> None:
    """A vulnerability list that no longer lists an item does not prove the check ran: record it, do not close."""
    if any(e.source_type == "rescan_absent" and e.location == f"analysis:{analysis.id}" for e in f.evidence):
        return
    f.evidence.append(
        Evidence(
            tenant_id=tenant_id,
            observation="inference",
            source_type="rescan_absent",
            tool="cybershield-rescan",
            tool_version="0.1.0",
            rule_id=f.rule_id,
            location=f"analysis:{analysis.id}",
            content_sha256=sha256_hex(f"absent|{analysis.id}|{fp}"),
            redacted_excerpt=f"同來源新報告涵蓋此主機但未再列出（來源：{', '.join(sorted(tools))}）；待人工確認",
            detail="無法得知該檢查項目在複測時確實執行，因此不自動標記為已修補。",
            data_origin=data_origin,
        )
    )
    add_edge(db, tenant_id, "analysis", analysis.id, "finding", f.id, "absent_unconfirmed", "inference")
