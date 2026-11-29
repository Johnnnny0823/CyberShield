"""Append-only, hash-chained audit log (T14)."""

import json
import uuid

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditLog, now
from app.security import redact, sha256_hex


def _canonical(entry: AuditLog) -> str:
    return json.dumps(
        {
            "tenant_id": str(entry.tenant_id) if entry.tenant_id else None,
            "actor": str(entry.actor_user_id) if entry.actor_user_id else None,
            "action": entry.action,
            "target_type": entry.target_type,
            "target_id": entry.target_id,
            "ts": entry.ts.isoformat(),
            "details": entry.details,
            "prev": entry.prev_hash,
        },
        sort_keys=True,
        ensure_ascii=False,
    )


def _clean(details: dict) -> dict:
    # Redact any string values; details must never carry secrets.
    out = {}
    for k, v in (details or {}).items():
        out[k] = redact(v) if isinstance(v, str) else v
    return out


def record(
    db: Session,
    action: str,
    *,
    tenant_id: uuid.UUID | None,
    actor_user_id: uuid.UUID | None,
    target_type: str = "",
    target_id: str | uuid.UUID = "",
    details: dict | None = None,
    ip: str | None = None,
) -> AuditLog:
    # Serialize appends per tenant chain within this transaction, otherwise two concurrent writers can read the
    # same prev_hash and fork the chain.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"audit:{tenant_id or 'system'}"})
    prev = db.scalar(
        select(AuditLog.entry_hash)
        .where(AuditLog.tenant_id == tenant_id if tenant_id else AuditLog.tenant_id.is_(None))
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    entry = AuditLog(
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        action=action,
        target_type=target_type,
        target_id=str(target_id or ""),
        ts=now(),
        ip_hash=sha256_hex(ip) if ip else "",
        details=_clean(details or {}),
        prev_hash=prev or "",
    )
    entry.entry_hash = sha256_hex(_canonical(entry))
    db.add(entry)
    return entry


def verify_chain(db: Session, tenant_id: uuid.UUID) -> tuple[bool, int]:
    """Recompute the chain; returns (ok, entries_checked)."""
    rows = db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(AuditLog.id)).all()
    prev = ""
    for row in rows:
        if row.prev_hash != prev or sha256_hex(_canonical(row)) != row.entry_hash:
            return False, len(rows)
        prev = row.entry_hash
    return True, len(rows)


# ----------------------------------------------------------------------------- external anchoring (K6)
def anchor(db: Session, tenant_id: uuid.UUID) -> dict:
    """The current chain head. Stored OUTSIDE the database (file, e-mail, printout), it lets a later check detect a
    chain that was rewritten by someone with database-administrator rights (recomputing all hashes is otherwise
    undetectable from inside the database)."""
    ok, count = verify_chain(db, tenant_id)
    head = db.execute(
        select(AuditLog.id, AuditLog.entry_hash)
        .where(AuditLog.tenant_id == tenant_id)
        .order_by(AuditLog.id.desc())
        .limit(1)
    ).first()
    return {
        "tenant_id": str(tenant_id),
        "last_id": head.id if head else None,
        "entry_hash": head.entry_hash if head else "",
        "entries": count,
        "chain_valid": ok,
        "anchored_at": now().isoformat(),
    }


def verify_anchor(db: Session, a: dict) -> tuple[bool, str]:
    tenant_id = uuid.UUID(a["tenant_id"])
    ok, count = verify_chain(db, tenant_id)
    if not ok:
        return False, "雜湊鏈驗證失敗：紀錄被修改"
    if a.get("last_id") is None:
        return True, "錨定時沒有紀錄"
    row = db.scalar(select(AuditLog.entry_hash).where(AuditLog.id == a["last_id"], AuditLog.tenant_id == tenant_id))
    if row is None:
        return False, f"錨定的第 {a['last_id']} 筆紀錄已不存在（紀錄被刪除）"
    if row != a["entry_hash"]:
        return False, "錨定的紀錄雜湊不同（整條鏈可能被重算改寫）"
    if count < a.get("entries", 0):
        return False, "紀錄數少於錨定時（紀錄被刪除）"
    return True, f"符合錨定（錨定後新增 {count - a.get('entries', 0)} 筆）"
