"""Scan worker process (ADR-007). Run: `python -m app.worker` (or `--once` for tests).

Claims jobs through the SECURITY DEFINER function claim_scan_job(), then binds the job's tenant so all
further reads/writes are RLS-scoped to that tenant.
"""

import argparse
import logging
import time

from sqlalchemy import text

from app import audit
from app.analyzers.archive import UnsafeArchive, read_zip
from app.analyzers.code_scan.runner import load_workspace, scan
from app.config import get_settings
from app.db import bind_tenant, new_session
from app.findings_service import persist
from app.models import Analysis, Asset, ScanJob, now
from app.security import configure_logging

log = logging.getLogger("cybershield.worker")


def process_one() -> bool:
    db = new_session()
    try:
        row = db.execute(text("SELECT job_id, job_tenant FROM claim_scan_job()")).first()
        db.commit()
        if row is None:
            return False
        job_id, tenant_id = row
        bind_tenant(db, tenant_id)
        job = db.get(ScanJob, job_id)
        analysis = db.get(Analysis, job.analysis_id)
        asset = db.get(Asset, job.asset_id)
        try:
            if asset is None or not asset.authorized:
                raise PermissionError("資產未授權，拒絕掃描")
            if job.source == "archive":
                files = read_zip(job.payload or b"").texts
            else:
                if not asset.workspace_path:
                    raise PermissionError("資產未設定工作區路徑")
                files = load_workspace(asset.workspace_path)
            result = scan(files, list(job.tools or []))
            persist(
                db,
                tenant_id=tenant_id,
                user_id=analysis.created_by,
                kind="code_scan",
                module="code_scan",
                title=analysis.title,
                input_bytes=b"",
                result=result,
                asset=asset,
                data_origin=analysis.data_origin,
                analysis=analysis,
            )
            states = {v["state"] for v in result.tool_status.values()}
            job.tool_status = result.tool_status
            job.status = "partial" if states & {"timeout", "error"} else "succeeded"
            analysis.status = job.status
        except (UnsafeArchive, PermissionError, ValueError) as e:
            job.status, job.error = "failed", str(e)[:1000]
            analysis.status = "failed"
            analysis.summary = {"level": "unknown", "finding_count": 0, "limitations": [f"掃描失敗：{e}"]}
        job.payload = None  # never keep uploaded source after the run
        job.finished_at = now()
        audit.record(
            db,
            "scan.finished",
            tenant_id=tenant_id,
            actor_user_id=None,
            target_type="scan_job",
            target_id=job.id,
            details={"status": job.status},
        )
        db.commit()
        return True
    except Exception:
        db.rollback()
        log.exception("worker failure")
        return True
    finally:
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true", help="process queued jobs then exit")
    args = parser.parse_args()
    configure_logging(get_settings().log_level)
    log.info("worker started")
    while True:
        worked = process_one()
        if args.once and not worked:
            return
        if not worked:
            time.sleep(2)


if __name__ == "__main__":
    main()
