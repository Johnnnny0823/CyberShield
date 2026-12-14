"""remediation_tasks.external_owner/external_contact: a task may be the responsibility of an outside vendor (ADR-045).

Only a company name and one contact channel are stored; no personal identifiers.

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("remediation_tasks", sa.Column("external_owner", sa.String(120), nullable=False, server_default=""))
    op.add_column("remediation_tasks", sa.Column("external_contact", sa.String(120), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("remediation_tasks", "external_contact")
    op.drop_column("remediation_tasks", "external_owner")
