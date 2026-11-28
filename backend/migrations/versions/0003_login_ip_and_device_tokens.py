"""Per-IP login throttling column; browser device tokens with RLS and a resolver function (ADR-025).

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

TENANT_MATCH = "tenant_id::text = current_setting('app.tenant_id', true)"


def upgrade() -> None:
    op.add_column("login_attempts", sa.Column("ip_hash", sa.String(64), nullable=False, server_default=""))
    op.create_index("ix_login_attempts_ip_hash", "login_attempts", ["ip_hash"])
    op.create_table(
        "device_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("scopes", postgresql.JSONB(), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute("ALTER TABLE device_tokens ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON device_tokens USING ({TENANT_MATCH}) WITH CHECK ({TENANT_MATCH})")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON device_tokens TO cs_app")
    # The extension presents only a token; the tenant is unknown until the token is resolved. This function
    # returns (token_id, tenant_id, scopes) for a valid, unexpired, unrevoked token hash and nothing else.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION resolve_device_token(p_hash text)
        RETURNS TABLE(token_id uuid, token_tenant uuid, token_scopes jsonb)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
          SELECT id, tenant_id, scopes FROM device_tokens
          WHERE token_hash = p_hash AND revoked_at IS NULL AND expires_at > now()
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION resolve_device_token(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION resolve_device_token(text) TO cs_app")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS resolve_device_token(text)")
    op.drop_table("device_tokens")
    op.drop_index("ix_login_attempts_ip_hash", "login_attempts")
    op.drop_column("login_attempts", "ip_hash")
