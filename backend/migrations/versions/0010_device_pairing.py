"""device_pairing_codes: short-lived one-time codes that the browser extension exchanges for a device token (K7).

Revision ID: 0010
Revises: 0009
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

TENANT_MATCH = "tenant_id::text = current_setting('app.tenant_id', true)"


def upgrade() -> None:
    op.create_table(
        "device_pairing_codes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("device_name", sa.String(200), nullable=False),
        sa.Column("token_days", sa.Integer, nullable=False),
        sa.Column(
            "created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute("ALTER TABLE device_pairing_codes ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON device_pairing_codes USING ({TENANT_MATCH}) WITH CHECK ({TENANT_MATCH})"
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON device_pairing_codes TO cs_app")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION resolve_pairing_code(p_hash text)
        RETURNS TABLE(code_id uuid, code_tenant uuid)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
          SELECT id, tenant_id FROM device_pairing_codes
          WHERE code_hash = p_hash AND used_at IS NULL AND expires_at > now()
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION resolve_pairing_code(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION resolve_pairing_code(text) TO cs_app")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS resolve_pairing_code(text)")
    op.drop_table("device_pairing_codes")
