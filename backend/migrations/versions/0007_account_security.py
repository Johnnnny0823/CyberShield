"""Account security: invitation / reset links, TOTP two-step verification, MFA login challenges (ADR-033).

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

TENANT_MATCH = "tenant_id::text = current_setting('app.tenant_id', true)"


def upgrade() -> None:
    op.add_column("users", sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("mfa_enabled", sa.Boolean, nullable=False, server_default=sa.false()))
    op.add_column("users", sa.Column("mfa_secret_enc", sa.Text, nullable=True))
    op.add_column("users", sa.Column("mfa_pending_secret_enc", sa.Text, nullable=True))
    op.add_column("users", sa.Column("mfa_last_step", sa.BigInteger, nullable=True))
    op.add_column(
        "users",
        sa.Column("mfa_recovery_hashes", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
    )

    # One-time links. Tenant-scoped with RLS; the unauthenticated accept step resolves a token through a
    # SECURITY DEFINER function that only returns a live (unused, unrevoked, unexpired) row.
    op.create_table(
        "account_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("role", sa.String(20), nullable=True),
        sa.Column(
            "user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True
        ),
        sa.Column(
            "created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("kind IN ('invite', 'reset')"),
        sa.CheckConstraint("role IS NULL OR role IN ('admin', 'analyst', 'viewer')"),
    )
    op.create_index("ix_account_tokens_tenant", "account_tokens", ["tenant_id"])
    op.execute("ALTER TABLE account_tokens ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON account_tokens USING ({TENANT_MATCH}) WITH CHECK ({TENANT_MATCH})")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON account_tokens TO cs_app")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION resolve_account_token(p_hash text)
        RETURNS TABLE(token_id uuid, token_tenant uuid, token_kind text, token_email text, token_role text,
                      token_user uuid, token_expires timestamptz)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
          SELECT id, tenant_id, kind, email, role, user_id, expires_at FROM account_tokens
          WHERE token_hash = p_hash AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION resolve_account_token(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION resolve_account_token(text) TO cs_app")

    # Second login step: password verified, waiting for a TOTP / recovery code. Short-lived, attempt-limited.
    op.create_table(
        "mfa_challenges",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer, nullable=False, server_default="0"),
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_challenges TO cs_app")


def downgrade() -> None:
    op.drop_table("mfa_challenges")
    op.execute("DROP FUNCTION IF EXISTS resolve_account_token(text)")
    op.drop_table("account_tokens")
    for c in (
        "mfa_recovery_hashes",
        "mfa_last_step",
        "mfa_pending_secret_enc",
        "mfa_secret_enc",
        "mfa_enabled",
        "password_changed_at",
    ):
        op.drop_column("users", c)
