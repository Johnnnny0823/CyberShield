"""remediation_tasks.self_attested: single-admin companies may self-confirm after a cooling-off period (ADR-041).

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "remediation_tasks", sa.Column("self_attested", sa.Boolean, nullable=False, server_default=sa.false())
    )


def downgrade() -> None:
    op.drop_column("remediation_tasks", "self_attested")
