"""Candidate event correlation (P1, F7). Produces CANDIDATE events only; every link is an inference.

E1 shared indicator : >=2 findings from different analyses mention the same indicator within the window.
E2 multi-source asset: one asset has findings from >=2 source modules within the window.
E3 credential chain  : a credential-request phishing finding and a secret-exposure finding within the window.
"""

from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.findings_service import add_edge
from app.models import Asset, Event, Finding, GraphEdge, Indicator, now
from app.security import sha256_hex

WINDOW = timedelta(days=7)
SECRET_RULES_PREFIX = ("CS-SECRET", "GITLEAKS-", "SKILL-SECRET", "MCP-PLAINTEXT-SECRET")


def _upsert(
    db: Session, tenant_id, rule: str, key: str, title: str, findings: list[Finding], basis: dict
) -> Event | None:
    ids = sorted(str(f.id) for f in findings)
    fp = sha256_hex(f"{rule}|{key}")
    ev = db.scalar(select(Event).where(Event.tenant_id == tenant_id, Event.fingerprint == fp))
    start, end = min(f.created_at for f in findings), max(f.created_at for f in findings)
    if ev is None:
        ev = Event(
            tenant_id=tenant_id,
            title=title,
            kind="candidate",
            basis={**basis, "rule": rule, "observation": "inference"},
            finding_ids=ids,
            window_start=start,
            window_end=end,
            fingerprint=fp,
        )
        db.add(ev)
        db.flush()
    else:
        ev.finding_ids = sorted(set(ev.finding_ids) | set(ids))
        ev.window_start, ev.window_end = min(ev.window_start, start), max(ev.window_end, end)
    for f in findings:
        add_edge(db, tenant_id, "event", ev.id, "finding", f.id, "groups", "inference")
    return ev


def correlate(db: Session, tenant_id) -> list[Event]:
    since = now() - WINDOW
    findings = db.scalars(
        select(Finding).where(
            Finding.tenant_id == tenant_id,
            Finding.created_at >= since,
            Finding.status.notin_(("false_positive", "remediated")),
        )
    ).all()
    by_id = {str(f.id): f for f in findings}
    events: list[Event] = []

    # E1: shared indicator
    edges = db.scalars(
        select(GraphEdge).where(
            GraphEdge.tenant_id == tenant_id, GraphEdge.src_type == "finding", GraphEdge.dst_type == "indicator"
        )
    ).all()
    groups: dict[str, list[Finding]] = defaultdict(list)
    for e in edges:
        if e.src_id in by_id:
            groups[e.dst_id].append(by_id[e.src_id])
    for ind_id, fs in groups.items():
        if len({f.analysis_id for f in fs}) >= 2:
            ind = db.get(Indicator, ind_id)
            if ind is None or ind.type == "url":
                continue
            ev = _upsert(
                db,
                tenant_id,
                "E1",
                ind_id,
                f"多次出現相同指標：{ind.type} {ind.value}",
                fs,
                {"indicator": {"type": ind.type, "value": ind.value}, "modules": sorted({f.source_module for f in fs})},
            )
            add_edge(db, tenant_id, "event", ev.id, "indicator", ind_id, "involves", "fact")
            events.append(ev)

    # E2: multi-source asset
    by_asset: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.asset_id:
            by_asset[str(f.asset_id)].append(f)
    for asset_id, fs in by_asset.items():
        modules = {f.source_module for f in fs}
        if len(modules) >= 2:
            asset = db.get(Asset, asset_id)
            ev = _upsert(
                db,
                tenant_id,
                "E2",
                asset_id,
                f"資產「{asset.name}」同時存在多來源風險",
                fs,
                {"asset_id": asset_id, "modules": sorted(modules)},
            )
            add_edge(db, tenant_id, "event", ev.id, "asset", asset_id, "involves", "fact")
            events.append(ev)

    # E3: credential chain
    phish = [f for f in findings if f.rule_id in ("MSG-CREDENTIAL-REQUEST", "MSG-BRAND-MISMATCH")]
    secrets = [f for f in findings if f.rule_id.startswith(SECRET_RULES_PREFIX)]
    if phish and secrets:
        events.append(
            _upsert(
                db,
                tenant_id,
                "E3",
                "credential-chain",
                "候選：釣魚索取憑證與憑證暴露同時存在",
                phish[:10] + secrets[:10],
                {"note": "兩類風險在同一時間窗出現；是否相關需人工確認。"},
            )
        )
    return events
