"""ORM models. See docs/ARCHITECTURE.md §4. Every tenant table carries tenant_id + data_origin."""

import uuid
from datetime import UTC, date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base, TenantScoped

JSONType = JSON().with_variant(JSONB(), "postgresql")

DATA_ORIGINS = ("authorized_real", "synthetic", "fixture", "demo")
SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("confirmed", "likely", "possible", "unknown")
EXPOSURES = ("internet", "internal", "unknown")
ROLES = ("owner", "admin", "analyst", "viewer")
OBSERVATIONS = ("fact", "inference", "unknown")
FINDING_STATUSES = ("open", "needs_confirmation", "accepted_risk", "remediated", "false_positive")
DECISION_OUTCOMES = ("approved", "rejected", "pending")


def now() -> datetime:
    return datetime.now(UTC)


def uid() -> uuid.UUID:
    return uuid.uuid4()


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN ({', '.join(repr(v) for v in values)})"


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(200))
    federation_opt_in: Mapped[bool] = mapped_column(Boolean, default=False)
    llm_opt_in: Mapped[bool] = mapped_column(Boolean, default=False)
    data_origin: Mapped[str] = mapped_column(String(20), default="authorized_real")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (CheckConstraint(_in("data_origin", DATA_ORIGINS)),)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    display_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(300))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # True when the password is shorter than the single-factor minimum (allowed only with two-step verification).
    password_requires_mfa: Mapped[bool] = mapped_column(Boolean, default=False)
    # TOTP two-step verification (ADR-033). Secrets are AES-GCM encrypted with CS_MFA_ENCRYPTION_KEY.
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_pending_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    mfa_recovery_hashes: Mapped[list] = mapped_column(JSONType, default=list)


class Membership(Base):
    __tablename__ = "memberships"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    role: Mapped[str] = mapped_column(String(20))
    __table_args__ = (
        UniqueConstraint("user_id", "tenant_id"),
        CheckConstraint(_in("role", ROLES)),
    )


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AccountToken(TenantScoped, Base):
    """One-time invitation / password-reset link (ADR-033). Only the SHA-256 of the token is stored."""

    __tablename__ = "account_tokens"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    email: Mapped[str] = mapped_column(String(320))
    role: Mapped[str | None] = mapped_column(String(20), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MfaChallenge(Base):
    __tablename__ = "mfa_challenges"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, default=0)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email_hash: Mapped[str] = mapped_column(String(64), index=True)
    ip_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    success: Mapped[bool] = mapped_column(Boolean)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class Asset(TenantScoped, Base):
    __tablename__ = "assets"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    criticality: Mapped[int] = mapped_column(Integer, default=2)
    exposure: Mapped[str] = mapped_column(String(20), default="unknown")
    owner: Mapped[str] = mapped_column(String(200), default="")
    authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    authorized_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    authorization_scope: Mapped[str] = mapped_column(Text, default="")
    workspace_path: Mapped[str] = mapped_column(Text, default="")
    data_origin: Mapped[str] = mapped_column(String(20), default="authorized_real")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)
    __table_args__ = (
        CheckConstraint("criticality BETWEEN 1 AND 4"),
        CheckConstraint(_in("exposure", EXPOSURES)),
        CheckConstraint(_in("data_origin", DATA_ORIGINS)),
    )


class Analysis(TenantScoped, Base):
    """One submission to an analyzer (message, skill, mcp, code_scan, sarif_import)."""

    __tablename__ = "analyses"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(30))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    input_sha256: Mapped[str] = mapped_column(String(64))
    input_meta: Mapped[dict] = mapped_column(JSONType, default=dict)
    summary: Mapped[dict] = mapped_column(JSONType, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="completed")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    data_origin: Mapped[str] = mapped_column(String(20), default="authorized_real")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    findings: Mapped[list["Finding"]] = relationship(back_populates="analysis")


class ScanJob(TenantScoped, Base):
    __tablename__ = "scan_jobs"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    analysis_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"))
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    tools: Mapped[list] = mapped_column(JSONType, default=list)
    tool_status: Mapped[dict] = mapped_column(JSONType, default=dict)
    source: Mapped[str] = mapped_column(String(20))  # "archive" | "workspace"
    payload: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # wiped after run
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    __table_args__ = (
        CheckConstraint(_in("status", ("queued", "running", "succeeded", "failed", "timeout", "partial"))),
    )


class Finding(TenantScoped, Base):
    __tablename__ = "findings"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"), nullable=True)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    source_module: Mapped[str] = mapped_column(String(30))
    category: Mapped[str] = mapped_column(String(20), default="security")  # security | quality
    rule_id: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[str] = mapped_column(String(10))
    exposure: Mapped[str] = mapped_column(String(20), default="unknown")
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    rank_key: Mapped[str] = mapped_column(String(40), default="", index=True)
    rank_reasons: Mapped[list] = mapped_column(JSONType, default=list)
    federation_flag: Mapped[bool] = mapped_column(Boolean, default=False)
    data_origin: Mapped[str] = mapped_column(String(20), default="authorized_real")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)
    analysis: Mapped[Analysis | None] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    __table_args__ = (
        CheckConstraint(_in("severity", SEVERITIES)),
        CheckConstraint(_in("confidence", CONFIDENCES)),
        CheckConstraint(_in("exposure", EXPOSURES)),
        CheckConstraint(_in("status", FINDING_STATUSES)),
        CheckConstraint(_in("data_origin", DATA_ORIGINS)),
    )


class Evidence(TenantScoped, Base):
    __tablename__ = "evidence"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    observation: Mapped[str] = mapped_column(String(10))
    source_type: Mapped[str] = mapped_column(String(40))
    tool: Mapped[str] = mapped_column(String(80))
    tool_version: Mapped[str] = mapped_column(String(80))
    rule_id: Mapped[str] = mapped_column(String(80))
    location: Mapped[str] = mapped_column(Text, default="")
    content_sha256: Mapped[str] = mapped_column(String(64))
    redacted_excerpt: Mapped[str] = mapped_column(Text, default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    data_origin: Mapped[str] = mapped_column(String(20), default="authorized_real")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    finding: Mapped[Finding] = relationship(back_populates="evidence")
    __table_args__ = (CheckConstraint(_in("observation", OBSERVATIONS)),)


class Indicator(TenantScoped, Base):
    __tablename__ = "indicators"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(30))
    value: Mapped[str] = mapped_column(String(500))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (UniqueConstraint("tenant_id", "type", "value"),)


class GraphEdge(TenantScoped, Base):
    __tablename__ = "graph_edges"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    src_type: Mapped[str] = mapped_column(String(30))
    src_id: Mapped[str] = mapped_column(String(64))
    dst_type: Mapped[str] = mapped_column(String(30))
    dst_id: Mapped[str] = mapped_column(String(64))
    relation: Mapped[str] = mapped_column(String(40))
    observation: Mapped[str] = mapped_column(String(10))
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (
        UniqueConstraint("tenant_id", "src_type", "src_id", "dst_type", "dst_id", "relation"),
        CheckConstraint(_in("observation", OBSERVATIONS)),
    )


class Event(TenantScoped, Base):
    __tablename__ = "events"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    kind: Mapped[str] = mapped_column(String(20), default="candidate")
    basis: Mapped[dict] = mapped_column(JSONType, default=dict)
    finding_ids: Mapped[list] = mapped_column(JSONType, default=list)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="open")
    fingerprint: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (UniqueConstraint("tenant_id", "fingerprint"),)


class IntelFeed(Base):
    """A real threat-intelligence feed (ADR-038): provenance, licence, freshness. Read-only for the app role."""

    __tablename__ = "intel_feeds"
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    title: Mapped[str] = mapped_column(Text)
    source_url: Mapped[str] = mapped_column(Text)
    license: Mapped[str] = mapped_column(Text)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    latest_period: Mapped[str] = mapped_column(String(20))
    sha256: Mapped[str] = mapped_column(String(64))
    rows: Mapped[int] = mapped_column(Integer)
    max_age_days: Mapped[int] = mapped_column(Integer)


class IntelDomain(Base):
    __tablename__ = "intel_domains"
    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    feed: Mapped[str] = mapped_column(ForeignKey("intel_feeds.name", ondelete="CASCADE"), primary_key=True)
    category: Mapped[str] = mapped_column(String(40))
    period: Mapped[str] = mapped_column(String(20))


class DevicePairingCode(TenantScoped, Base):
    """One-time, 10-minute code the extension exchanges for a device token (K7): no long token is copied around."""

    __tablename__ = "device_pairing_codes"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    device_name: Mapped[str] = mapped_column(String(200))
    token_days: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RemediationTask(TenantScoped, Base):
    """A finding turned into an assignable improvement task (ADR-037). "verified" is only ever set by a rescan that
    no longer observes the finding, or — for findings that cannot be rescanned — by a second person."""

    __tablename__ = "remediation_tasks"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), unique=True)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    priority: Mapped[str] = mapped_column(String(4))
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    steps: Mapped[list] = mapped_column(JSONType, default=list)
    status: Mapped[str] = mapped_column(String(24), default="todo")
    verification_method: Mapped[str] = mapped_column(String(20))
    fix_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    submitted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    verification_analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="SET NULL"), nullable=True
    )
    verification_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_until: Mapped[date | None] = mapped_column(Date, nullable=True)
    self_attested: Mapped[bool] = mapped_column(Boolean, default=False)
    external_owner: Mapped[str] = mapped_column(String(120), default="")  # ADR-045: outside vendor, company name
    external_contact: Mapped[str] = mapped_column(String(120), default="")  # one contact channel, no personal IDs
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class Decision(TenantScoped, Base):
    __tablename__ = "decisions"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=True)
    event_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), nullable=True)
    recommendation: Mapped[str] = mapped_column(Text)
    outcome: Mapped[str] = mapped_column(String(10), default="pending")
    rationale: Mapped[str] = mapped_column(Text, default="")
    decided_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (CheckConstraint(_in("outcome", DECISION_OUTCOMES)),)


class Explanation(TenantScoped, Base):
    __tablename__ = "explanations"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(40))
    model: Mapped[str] = mapped_column(String(80), default="")
    content: Mapped[dict] = mapped_column(JSONType)
    input_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AuditLog(Base):
    """Append-only (UPDATE/DELETE revoked from cs_app in migration). Hash-chained per tenant."""

    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    action: Mapped[str] = mapped_column(String(60))
    target_type: Mapped[str] = mapped_column(String(40), default="")
    target_id: Mapped[str] = mapped_column(String(64), default="")
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    ip_hash: Mapped[str] = mapped_column(String(64), default="")
    details: Mapped[dict] = mapped_column(JSONType, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    entry_hash: Mapped[str] = mapped_column(String(64), default="")


class FederationRound(Base):
    """Cross-tenant research prototype round (ADR-012). Holds only public parameters and totals."""

    __tablename__ = "federation_rounds"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    label: Mapped[str] = mapped_column(String(200))
    categories: Mapped[list] = mapped_column(JSONType)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    participants: Mapped[list] = mapped_column(JSONType)
    k_min: Mapped[int] = mapped_column(Integer)
    modulus: Mapped[str] = mapped_column(String(40))
    bound: Mapped[int] = mapped_column(BigInteger)
    nodes: Mapped[list] = mapped_column(JSONType)
    status: Mapped[str] = mapped_column(String(20), default="open")
    totals: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    alerts: Mapped[list] = mapped_column(JSONType, default=list)
    error: Mapped[str] = mapped_column(Text, default="")
    data_origin: Mapped[str] = mapped_column(String(20), default="synthetic")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FederationSubmission(TenantScoped, Base):
    """Records THAT a tenant submitted (never the values or shares)."""

    __tablename__ = "federation_submissions"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    round_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("federation_rounds.id", ondelete="CASCADE"))
    nonce: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20))
    submitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (UniqueConstraint("tenant_id", "round_id"),)


class DeviceToken(TenantScoped, Base):
    """Write-only credential for the browser extension (ADR-025). Only the SHA-256 of the token is stored."""

    __tablename__ = "device_tokens"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[list] = mapped_column(JSONType, default=lambda: ["browser:report"])
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ----------------------------------------------------------------------------- Incident Intelligence (Phase 2 M3)
# Global, curated knowledge base. The application role can only SELECT (migration 0004); imports run with the
# admin role via `python -m app.cli kb-import`, so tenants cannot poison it (SELF_SECURITY_AUDIT, ADR-030).
class KbSource(Base):
    __tablename__ = "kb_sources"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    name: Mapped[str] = mapped_column(Text)
    publisher: Mapped[str] = mapped_column(String(300))
    url: Mapped[str] = mapped_column(Text)
    version: Mapped[str] = mapped_column(String(200))
    retrieved_at: Mapped[str] = mapped_column(String(20))
    license_status: Mapped[str] = mapped_column(String(40))
    license_note: Mapped[str] = mapped_column(Text)


class KbPassage(Base):
    __tablename__ = "kb_passages"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    source_key: Mapped[str] = mapped_column(ForeignKey("kb_sources.key", ondelete="CASCADE"), index=True)
    locator: Mapped[str] = mapped_column(String(300))
    phase: Mapped[str] = mapped_column(String(30), index=True)
    tags: Mapped[list] = mapped_column(JSONType)
    applies_to: Mapped[str] = mapped_column(Text)
    text: Mapped[str] = mapped_column(Text)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (CheckConstraint("phase IN ('prevention', 'detection_response', 'recovery')"),)


class KbCase(Base):
    __tablename__ = "kb_cases"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    source_key: Mapped[str] = mapped_column(ForeignKey("kb_sources.key", ondelete="CASCADE"))
    event_date: Mapped[str | None] = mapped_column(String(20), nullable=True)
    title: Mapped[str] = mapped_column(String(300))
    organization: Mapped[str] = mapped_column(String(300))
    industry: Mapped[str | None] = mapped_column(String(200), nullable=True)
    attack_type: Mapped[str] = mapped_column(String(300))
    tags: Mapped[list] = mapped_column(JSONType)
    company_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    root_cause: Mapped[str | None] = mapped_column(Text, nullable=True)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_actions: Mapped[str | None] = mapped_column(Text, nullable=True)
    media_claims: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_level: Mapped[str] = mapped_column(String(60))
    verification_status: Mapped[str] = mapped_column(String(60))
    url: Mapped[str] = mapped_column(Text)


class KbIncident(Base):
    """One entry of a third-party compiled Taiwan incident timeline (ADR-031). Facts + news links only."""

    __tablename__ = "kb_incidents"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    source_key: Mapped[str] = mapped_column(ForeignKey("kb_sources.key", ondelete="CASCADE"))
    event_date: Mapped[str] = mapped_column(String(10))
    summary: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(20))
    verification: Mapped[str] = mapped_column(String(20))
    industry: Mapped[str] = mapped_column(String(40))
    ai_related: Mapped[bool] = mapped_column(Boolean)
    international: Mapped[bool] = mapped_column(Boolean)
    tags: Mapped[list] = mapped_column(JSONType)
    news: Mapped[list] = mapped_column(JSONType)
