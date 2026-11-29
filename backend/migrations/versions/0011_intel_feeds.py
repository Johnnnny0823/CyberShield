"""intel_feeds / intel_domains: legal, traceable, refreshable threat intelligence (PRODUCT_USABILITY_REVIEW §6, ADR-038).

Global tables, read-only for the application role (same poisoning control as the knowledge base).

Revision ID: 0011
Revises: 0010
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intel_feeds",
        sa.Column("name", sa.String(40), primary_key=True),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("source_url", sa.Text, nullable=False),
        sa.Column("license", sa.Text, nullable=False),
        sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("latest_period", sa.String(20), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("rows", sa.Integer, nullable=False),
        sa.Column("max_age_days", sa.Integer, nullable=False),
    )
    op.create_table(
        "intel_domains",
        sa.Column("domain", sa.String(253), nullable=False),
        sa.Column("feed", sa.String(40), sa.ForeignKey("intel_feeds.name", ondelete="CASCADE"), nullable=False),
        sa.Column("category", sa.String(40), nullable=False),
        sa.Column("period", sa.String(20), nullable=False),
        sa.PrimaryKeyConstraint("feed", "domain"),
    )
    op.create_index("ix_intel_domains_domain", "intel_domains", ["domain"])
    for t in ("intel_feeds", "intel_domains"):
        op.execute(f"REVOKE ALL ON {t} FROM cs_app")
        op.execute(f"GRANT SELECT ON {t} TO cs_app")


def downgrade() -> None:
    op.drop_table("intel_domains")
    op.drop_table("intel_feeds")
