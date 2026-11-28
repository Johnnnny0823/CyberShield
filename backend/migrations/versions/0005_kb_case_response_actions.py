"""kb_cases.response_actions: company-stated response / recovery actions (Phase 2 M3 follow-up).

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("kb_cases", sa.Column("response_actions", sa.Text, nullable=True))


def downgrade() -> None:
    op.drop_column("kb_cases", "response_actions")
