"""Operator CLI.

python -m app.cli create-tenant --name "My Co" --email owner@my.co      (password read from CS_NEW_PASSWORD or prompt)
python -m app.cli seed-demo                                             (3 clearly-labelled demo companies)
python -m app.cli federation-round --days 7 --k-min 3                   (simulated round among opted-in demo tenants)
python -m app.cli fix-task-priority [--apply | --rollback RUN]          (P1-1 task priority repair; dry run by default)
"""

import argparse
import getpass
import json
import os
import secrets
import sys
import uuid
from datetime import timedelta

from sqlalchemy import select

from app import passwords
from app.analyzers import mcp_audit, skill_audit
from app.analyzers.archive import single_text
from app.analyzers.message_url import analyze_message
from app.audit import record
from app.config import REPO_ROOT
from app.db import bind_tenant, session_scope
from app.findings_service import persist
from app.models import Asset, Membership, Tenant, User, now
from app.security import hash_password

DATASETS = REPO_ROOT / "fixtures" / "datasets"
DEMO_COMPANIES = [
    ("示範企業 A（合成資料）", "owner@demo-a.test", [0, 1, 2, 4, 8, 11, 5]),
    ("示範企業 B（合成資料）", "owner@demo-b.test", [0, 1, 3, 9, 12, 5]),
    ("示範企業 C（合成資料）", "owner@demo-c.test", [0, 2, 6, 13, 18, 5]),
]


def _password(env: str) -> tuple[str, bool]:
    pw = os.environ.get(env)
    if pw:
        return pw, False
    return secrets.token_urlsafe(12), True


def create_tenant(name: str, email: str, data_origin: str = "authorized_real") -> None:
    pw = os.environ.get("CS_NEW_PASSWORD") or getpass.getpass("Owner password (15+ characters; a sentence is fine): ")
    errors = passwords.check(pw, context=(email,))
    if errors:
        sys.exit(" ".join(errors))
    with session_scope() as db:
        if db.scalar(select(User).where(User.email == email.lower())):
            sys.exit("user already exists")
        t = Tenant(name=name, data_origin=data_origin)
        u = User(email=email.lower(), display_name=email.split("@")[0], password_hash=hash_password(pw))
        db.add_all([t, u])
        db.flush()
        db.add(Membership(user_id=u.id, tenant_id=t.id, role="owner"))
        bind_tenant(db, t.id)
        record(db, "tenant.create", tenant_id=t.id, actor_user_id=u.id, details={"via": "cli"})
    print(f"created tenant '{name}' with owner {email}")


def reset_account(email: str, disable_mfa: bool) -> None:
    """Owner recovery when nobody in the company can issue a reset link (ADR-033). Needs shell access to the server."""
    from sqlalchemy import update

    from app.models import AuthSession

    pw = os.environ.get("CS_NEW_PASSWORD") or getpass.getpass("New password: ")
    with session_scope() as db:
        u = db.scalar(select(User).where(User.email == email.lower()))
        if u is None:
            sys.exit("no such user")
        errors = passwords.check(pw, context=(email,), with_mfa=bool(u.mfa_enabled) and not disable_mfa)
        if errors:
            sys.exit(" ".join(errors))
        u.password_hash, u.password_changed_at = hash_password(pw), now()
        u.password_requires_mfa = not passwords.single_factor_ok(pw)
        if disable_mfa:
            u.mfa_enabled, u.mfa_secret_enc, u.mfa_last_step, u.mfa_recovery_hashes = False, None, None, []
        db.execute(update(AuthSession).where(AuthSession.user_id == u.id).values(revoked_at=now()))
        for m in db.scalars(select(Membership).where(Membership.user_id == u.id)):
            bind_tenant(db, m.tenant_id)
            record(db, "account.reset_via_cli", tenant_id=m.tenant_id, actor_user_id=u.id,
                   details={"mfa_disabled": disable_mfa})  # fmt: skip
    print(
        f"password reset for {email}; all sessions signed out"
        + ("; two-step verification disabled" if disable_mfa else "")
    )


def audit_anchor(out: str) -> None:
    """Append the current audit-chain head of every tenant to a JSON-lines file kept outside the database (K6)."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.audit import anchor
    from app.config import get_settings

    eng = create_engine(get_settings().admin_database_url)
    with Session(eng) as db, open(out, "a", encoding="utf-8") as f:
        for t in db.scalars(select(Tenant)):
            a = anchor(db, t.id)
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
            print(f"{t.name}: entries={a['entries']} head={a['entry_hash'][:16]} valid={a['chain_valid']}")
    eng.dispose()


def audit_verify(anchors: str) -> int:
    """Verify the database against the LATEST anchor of each tenant in the file. Exit code 1 on any mismatch."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.audit import verify_anchor
    from app.config import get_settings

    latest: dict[str, dict] = {}
    for line in open(anchors, encoding="utf-8"):
        if line.strip():
            a = json.loads(line)
            latest[a["tenant_id"]] = a
    eng = create_engine(get_settings().admin_database_url)
    bad = 0
    with Session(eng) as db:
        for a in latest.values():
            ok, msg = verify_anchor(db, a)
            bad += not ok
            print(("OK  " if ok else "FAIL") + f" {a['tenant_id']}: {msg}")
    eng.dispose()
    return 1 if bad else 0


def seed_demo() -> None:
    pw, generated = _password("CS_DEMO_PASSWORD")
    msgs = [json.loads(line) for line in (DATASETS / "phishing_zh_v1.jsonl").read_text(encoding="utf-8").splitlines()]
    tools = json.loads((DATASETS / "ai_tools_v1.json").read_text(encoding="utf-8"))
    with session_scope() as db:
        for name, email, idx in DEMO_COMPANIES:
            if db.scalar(select(User).where(User.email == email)):
                print(f"skip {email}: exists")
                continue
            t = Tenant(name=name, data_origin="demo", federation_opt_in=True)
            u = User(email=email, display_name=f"{name} 管理者", password_hash=hash_password(pw))
            db.add_all([t, u])
            db.flush()
            db.add(Membership(user_id=u.id, tenant_id=t.id, role="owner"))
            bind_tenant(db, t.id)
            mail = Asset(
                tenant_id=t.id,
                type="email_account",
                name="公司共用信箱",
                criticality=3,
                exposure="internet",
                data_origin="demo",
            )
            web = Asset(
                tenant_id=t.id, type="web_app", name="官方網站", criticality=4, exposure="internet", data_origin="demo"
            )
            ai = Asset(
                tenant_id=t.id,
                type="ai_skill",
                name="AI 助理工具",
                criticality=2,
                exposure="internal",
                data_origin="demo",
            )
            db.add_all([mail, web, ai])
            db.flush()
            for i in idx:
                m = msgs[i]
                res = analyze_message(m["text"], m.get("sender", ""), m["channel"])
                persist(
                    db,
                    tenant_id=t.id,
                    user_id=u.id,
                    kind="message",
                    module="message_url",
                    title=f"訊息檢查（{m['channel']}）示範資料 {m['id']}",
                    input_bytes=m["text"].encode(),
                    result=res,
                    asset=mail,
                    data_origin="demo",
                )
            s = tools["skills"][idx[1] + 5]
            res = skill_audit.audit_bundle(single_text("SKILL.md", s["text"].encode()))
            persist(
                db,
                tenant_id=t.id,
                user_id=u.id,
                kind="skill",
                module="skill_audit",
                title=f"Skill 稽核：示範資料 {s['id']}",
                input_bytes=s["text"].encode(),
                result=res,
                asset=ai,
                data_origin="demo",
            )
            cfg = tools["mcp"][4 + idx[1] % 4]
            res, redacted = mcp_audit.audit(json.dumps(cfg["config"]), "")
            res.meta["redacted_config"] = redacted
            persist(
                db,
                tenant_id=t.id,
                user_id=u.id,
                kind="mcp",
                module="mcp_audit",
                title=f"MCP 稽核：示範資料 {cfg['id']}",
                input_bytes=json.dumps(cfg).encode(),
                result=res,
                asset=ai,
                data_origin="demo",
            )
            record(db, "tenant.seed_demo", tenant_id=t.id, actor_user_id=u.id, details={"data_origin": "demo"})
            print(f"seeded {name}: {email}")
    if generated:
        print(f"demo password (shown once, set CS_DEMO_PASSWORD to choose your own): {pw}")


def federation_round(days: int, k_min: int) -> None:
    from app.federation.coordinator import run_round

    with session_scope() as db:
        ids = list(
            db.scalars(
                select(Tenant.id).where(
                    Tenant.federation_opt_in.is_(True), Tenant.data_origin.in_(("synthetic", "demo"))
                )
            ).all()
        )
        end = now()
        res = run_round(db, label="cli round", start=end - timedelta(days=days), end=end, k_min=k_min, tenant_ids=ids)
        print(
            json.dumps(
                {
                    "status": res.round.status,
                    "totals": res.round.totals,
                    "alerts": res.round.alerts,
                    "timings_ms": res.timings_ms,
                    "bytes_sent": res.bytes_sent,
                    "error": res.round.error,
                },
                ensure_ascii=False,
                indent=2,
            )
        )


def _require_http_nodes() -> list:
    from app.federation.coordinator import HttpNodeClient, default_nodes

    nodes = default_nodes()
    if not all(isinstance(n, HttpNodeClient) for n in nodes):
        sys.exit("separate-process federation steps need HTTP nodes: set CS_FEDERATION_NODE_URLS")
    return nodes


def federation_open(days: int, k_min: int) -> None:
    """Coordinator: open a round. Reads only tenant ids that opted in, never findings."""
    from app.federation.coordinator import open_round

    nodes = _require_http_nodes()
    with session_scope() as db:
        ids = list(
            db.scalars(
                select(Tenant.id).where(
                    Tenant.federation_opt_in.is_(True), Tenant.data_origin.in_(("synthetic", "demo"))
                )
            ).all()
        )
        end = now()
        rnd = open_round(
            db,
            label="separate-process round",
            start=end - timedelta(days=days),
            end=end,
            tenant_ids=ids,
            k_min=k_min,
            nodes=nodes,
        )
        db.flush()
        print(json.dumps({"round_id": str(rnd.id), "status": rnd.status, "participants": rnd.participants}))


def federation_submit(round_id: str, tenant_id: str) -> None:
    """One company's client: reads ONLY its own tenant (RLS-bound), sends one share to each node."""
    from app.federation.coordinator import client_submit
    from app.models import FederationRound

    nodes = _require_http_nodes()
    with session_scope() as db:
        rnd = db.get(FederationRound, uuid.UUID(round_id))
        if rnd is None or rnd.status != "open":
            sys.exit("round not open")
        dims = client_submit(db, uuid.UUID(tenant_id), round_id, nodes, rnd.window_start, rnd.window_end)
        print(json.dumps({"tenant_id": tenant_id, "submitted_dims": dims}))


def federation_finalize(round_id: str) -> None:
    """Coordinator: reconstruct totals from node sums only."""
    from app.federation.coordinator import finalize_round
    from app.models import FederationRound

    nodes = _require_http_nodes()
    with session_scope() as db:
        rnd = db.get(FederationRound, uuid.UUID(round_id))
        if rnd is None:
            sys.exit("unknown round")
        finalize_round(db, rnd, nodes=nodes)
        print(
            json.dumps(
                {"status": rnd.status, "totals": rnd.totals, "alerts": rnd.alerts, "error": rnd.error},
                ensure_ascii=False,
            )
        )


def federation_feedback(round_id: str, tenant_id: str) -> None:
    """One company: flag its own findings from the published alerts (ADR-013)."""
    from app.federation.coordinator import client_apply_feedback
    from app.models import FederationRound

    with session_scope() as db:
        client_apply_feedback(db, uuid.UUID(tenant_id), db.get(FederationRound, uuid.UUID(round_id)))
        print(json.dumps({"tenant_id": tenant_id, "feedback": "applied"}))


def kb_import() -> None:
    """Import fixtures/kb into the knowledge base. Uses the ADMIN database URL: the app role is read-only there."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.config import get_settings
    from app.incidents import import_kb

    eng = create_engine(get_settings().admin_database_url)
    with Session(eng) as db:
        counts = import_kb(db)
        db.commit()
    eng.dispose()
    print(json.dumps(counts))


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m app.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-tenant")
    c.add_argument("--name", required=True)
    c.add_argument("--email", required=True)
    sub.add_parser("seed-demo")
    sub.add_parser("intel-refresh", help="download and import real threat intel (165 fraud domains), admin role")
    aa = sub.add_parser("audit-anchor", help="append audit-chain heads to a file outside the database (K6)")
    aa.add_argument("--out", required=True)
    av = sub.add_parser("audit-verify", help="verify the audit log against an anchor file")
    av.add_argument("--anchors", required=True)
    ra = sub.add_parser("reset-account", help="owner recovery: set a new password (and optionally disable 2FA)")
    ra.add_argument("--email", required=True)
    ra.add_argument("--disable-mfa", action="store_true")
    f = sub.add_parser("federation-round")
    f.add_argument("--days", type=int, default=7)
    f.add_argument("--k-min", type=int, default=3)
    fo = sub.add_parser("federation-open")
    fo.add_argument("--days", type=int, default=7)
    fo.add_argument("--k-min", type=int, default=3)
    fs = sub.add_parser("federation-submit")
    fs.add_argument("--round", required=True)
    fs.add_argument("--tenant-id", required=True)
    ff = sub.add_parser("federation-finalize")
    ff.add_argument("--round", required=True)
    fb = sub.add_parser("federation-feedback")
    fb.add_argument("--round", required=True)
    fb.add_argument("--tenant-id", required=True)
    sub.add_parser("kb-import")
    tp = sub.add_parser("fix-task-priority", help="P1-1 data repair: dry run unless --apply; --rollback RUN undoes")
    tp.add_argument("--apply", action="store_true", help="write the changes (default: dry run, nothing written)")
    tp.add_argument("--tenant-id", help="limit to one company")
    tp.add_argument("--rollback", metavar="RUN", help="restore the values changed by an earlier --apply run")
    rf = sub.add_parser("kb-refresh-incidents", help="fetch the Taiwan incident timeline page once (>= 6 days apart)")
    rf.add_argument("--force", action="store_true", help="ignore the minimum interval")
    rf.add_argument("--dry-run", action="store_true", help="fetch and validate, print the diff, do not write")
    a = p.parse_args()
    if a.cmd == "fix-task-priority":
        from app import task_priority_backfill as tpb

        out = tpb.rollback(a.rollback) if a.rollback else tpb.run(apply=a.apply, tenant_id=a.tenant_id)
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return
    if a.cmd == "kb-import":
        kb_import()
        return
    if a.cmd == "kb-refresh-incidents":
        from app.kb_refresh import RefreshRefused, refresh

        try:
            print(json.dumps(refresh(force=a.force, dry_run=a.dry_run), ensure_ascii=False))
        except RefreshRefused as e:
            print(f"refused: {e}")
        return
    if a.cmd == "federation-open":
        federation_open(a.days, a.k_min)
        return
    if a.cmd == "federation-submit":
        federation_submit(a.round, a.tenant_id)
        return
    if a.cmd == "federation-finalize":
        federation_finalize(a.round)
        return
    if a.cmd == "federation-feedback":
        federation_feedback(a.round, a.tenant_id)
        return
    if a.cmd == "create-tenant":
        create_tenant(a.name, a.email)
    elif a.cmd == "seed-demo":
        seed_demo()
    elif a.cmd == "intel-refresh":
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session as _S

        from app.config import get_settings
        from app.intel_feeds import import_tw165

        eng = create_engine(get_settings().admin_database_url)
        with _S(eng) as db:
            print(json.dumps(import_tw165(db), ensure_ascii=False))
            db.commit()
        eng.dispose()
    elif a.cmd == "audit-anchor":
        audit_anchor(a.out)
    elif a.cmd == "audit-verify":
        sys.exit(audit_verify(a.anchors))
    elif a.cmd == "reset-account":
        reset_account(a.email, a.disable_mfa)
    else:
        federation_round(a.days, a.k_min)


if __name__ == "__main__":
    main()
