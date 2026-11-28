"""Row-level security, append-only audit log, worker claim function (ADR-003, ADR-007, T3, T14).

Revision ID: 0002
Revises: 0001
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TENANT_TABLES = [
    "assets",
    "analyses",
    "scan_jobs",
    "findings",
    "evidence",
    "indicators",
    "graph_edges",
    "events",
    "decisions",
    "explanations",
]

TENANT_MATCH = "tenant_id::text = current_setting('app.tenant_id', true)"


def upgrade() -> None:
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING ({TENANT_MATCH}) WITH CHECK ({TENANT_MATCH})")

    # Audit log: readable only within the bound tenant (or tenant-less system entries), insert-only.
    op.execute("ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY audit_read ON audit_logs FOR SELECT USING (tenant_id IS NULL OR {TENANT_MATCH})")
    op.execute(
        f"CREATE POLICY audit_insert ON audit_logs FOR INSERT WITH CHECK (tenant_id IS NULL OR {TENANT_MATCH})"
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM cs_app")

    # Worker claims the next queued job across tenants without needing BYPASSRLS; it then binds
    # the returned tenant for all further work.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION claim_scan_job()
        RETURNS TABLE(job_id uuid, job_tenant uuid)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        BEGIN
          RETURN QUERY
          UPDATE scan_jobs SET status = 'running', started_at = now()
          WHERE id = (
            SELECT id FROM scan_jobs WHERE status = 'queued'
            ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1
          )
          RETURNING id, tenant_id;
        END $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION claim_scan_job() FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION claim_scan_job() TO cs_app")

    # Tables created by migration 0001 before default privileges applied in some setups: grant explicitly.
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO cs_app")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM cs_app")
    op.execute("REVOKE ALL ON alembic_version FROM cs_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO cs_app")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS claim_scan_job()")
    op.execute("DROP POLICY IF EXISTS audit_read ON audit_logs")
    op.execute("DROP POLICY IF EXISTS audit_insert ON audit_logs")
    op.execute("ALTER TABLE audit_logs DISABLE ROW LEVEL SECURITY")
    for t in TENANT_TABLES:
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
