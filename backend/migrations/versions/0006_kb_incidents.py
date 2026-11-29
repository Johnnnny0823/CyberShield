"""kb_incidents: Taiwan public incident timeline snapshot (ipas-quiz, author-reported permission; ADR-031).

Global, read-only for the application role (same poisoning control as the other kb_* tables).

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kb_incidents",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("source_key", sa.String(80), sa.ForeignKey("kb_sources.key", ondelete="CASCADE"), nullable=False),
        sa.Column("event_date", sa.String(10), nullable=False),
        sa.Column("summary", sa.Text, nullable=False),
        sa.Column("category", sa.String(40), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("verification", sa.String(20), nullable=False),
        sa.Column("industry", sa.String(40), nullable=False),
        sa.Column("ai_related", sa.Boolean, nullable=False),
        sa.Column("international", sa.Boolean, nullable=False),
        sa.Column("tags", postgresql.JSONB(), nullable=False),
        sa.Column("news", postgresql.JSONB(), nullable=False),
    )
    op.create_index("ix_kb_incidents_category_date", "kb_incidents", ["category", "event_date"])
    op.execute("REVOKE ALL ON kb_incidents FROM cs_app")
    op.execute("GRANT SELECT ON kb_incidents TO cs_app")


def downgrade() -> None:
    op.drop_table("kb_incidents")
