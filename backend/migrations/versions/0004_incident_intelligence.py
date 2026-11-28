"""Incident Intelligence knowledge base (ADR-026, ADR-027, ADR-030): global, read-only for the app role.

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.create_table(
        "kb_sources",
        sa.Column("key", sa.String(80), primary_key=True),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("publisher", sa.String(300), nullable=False),
        sa.Column("url", sa.Text, nullable=False),
        sa.Column("version", sa.String(200), nullable=False),
        sa.Column("retrieved_at", sa.String(20), nullable=False),
        sa.Column("license_status", sa.String(40), nullable=False),
        sa.Column("license_note", sa.Text, nullable=False),
    )
    op.create_table(
        "kb_passages",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column(
            "source_key", sa.String(80), sa.ForeignKey("kb_sources.key", ondelete="CASCADE"), nullable=False, index=True
        ),
        sa.Column("locator", sa.String(300), nullable=False),
        sa.Column("phase", sa.String(30), nullable=False, index=True),
        sa.Column("tags", postgresql.JSONB(), nullable=False),
        sa.Column("applies_to", sa.Text, nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        sa.Column("truncated", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.CheckConstraint("phase IN ('prevention', 'detection_response', 'recovery')"),
    )
    op.execute("CREATE INDEX ix_kb_passages_text_trgm ON kb_passages USING gin (text gin_trgm_ops)")
    op.create_table(
        "kb_cases",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("source_key", sa.String(80), sa.ForeignKey("kb_sources.key", ondelete="CASCADE"), nullable=False),
        sa.Column("event_date", sa.String(20), nullable=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("organization", sa.String(300), nullable=False),
        sa.Column("industry", sa.String(200), nullable=True),
        sa.Column("attack_type", sa.String(300), nullable=False),
        sa.Column("tags", postgresql.JSONB(), nullable=False),
        sa.Column("company_statement", sa.Text, nullable=True),
        sa.Column("root_cause", sa.Text, nullable=True),
        sa.Column("impact", sa.Text, nullable=True),
        sa.Column("media_claims", sa.Text, nullable=True),
        sa.Column("evidence_level", sa.String(60), nullable=False),
        sa.Column("verification_status", sa.String(60), nullable=False),
        sa.Column("url", sa.Text, nullable=False),
    )
    # Knowledge-base poisoning control: the application role may only read.
    for t in ("kb_sources", "kb_passages", "kb_cases"):
        op.execute(f"REVOKE ALL ON {t} FROM cs_app")
        op.execute(f"GRANT SELECT ON {t} TO cs_app")


def downgrade() -> None:
    op.drop_table("kb_cases")
    op.drop_table("kb_passages")
    op.drop_table("kb_sources")
