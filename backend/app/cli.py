"""Operator CLI.

python -m app.cli create-tenant --name "My Co" --email owner@my.co      (password read from CS_NEW_PASSWORD or prompt)
python -m app.cli seed-demo                                             (3 clearly-labelled demo companies)
python -m app.cli federation-round --days 7 --k-min 3                   (simulated round among opted-in demo tenants)
"""

import argparse
import getpass
import json
import os
import secrets
import sys
from datetime import timedelta

from sqlalchemy import select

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
    pw = os.environ.get("CS_NEW_PASSWORD") or getpass.getpass("Owner password (min 12 chars): ")
    if len(pw) < 12:
        sys.exit("password must be at least 12 characters")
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


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m app.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-tenant")
    c.add_argument("--name", required=True)
    c.add_argument("--email", required=True)
    sub.add_parser("seed-demo")
    f = sub.add_parser("federation-round")
    f.add_argument("--days", type=int, default=7)
    f.add_argument("--k-min", type=int, default=3)
    a = p.parse_args()
    if a.cmd == "create-tenant":
        create_tenant(a.name, a.email)
    elif a.cmd == "seed-demo":
        seed_demo()
    else:
        federation_round(a.days, a.k_min)


if __name__ == "__main__":
    main()
