"""Weekly job: refresh the Taiwan incident timeline snapshot and load it into the local knowledge base (ADR-031).

Run by Windows Task Scheduler (see scripts/register_incident_refresh_task.ps1) or by hand:
    cd backend && uv run python scripts/incident_refresh_job.py

What it does, in order:
  1. app.kb_refresh.refresh(): one GET of one page (operator consent; >= 6 days apart); validate; atomic write.
  2. kb-import into the database named by CS_ADMIN_DATABASE_URL (idempotent; also retried every run, so a run
     where the database was down is caught up next time).
  3. Append one JSON line to backend/logs/incident_refresh.log.
It never commits to Git: a changed snapshot shows up in `git status` for the author to review.
Exit code: 0 = ok / unchanged / refused by interval; 1 = fetch, validation or import error (see log).
"""

import datetime as dt
import json
import sys
import traceback
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
LOG = BACKEND / "logs" / "incident_refresh.log"


def _import_kb() -> dict:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.config import get_settings
    from app.incidents import import_kb

    eng = create_engine(get_settings().admin_database_url, connect_args={"connect_timeout": 10})
    try:
        with Session(eng) as db:
            counts = import_kb(db)
            db.commit()
        return counts
    finally:
        eng.dispose()


def _refresh_intel(min_age_days: int = 28) -> dict:
    """Monthly 165 fraud-domain feed (ADR-038): re-download when older than ~4 weeks."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.config import get_settings
    from app.intel_feeds import feed_status, import_tw165

    eng = create_engine(get_settings().admin_database_url, connect_args={"connect_timeout": 10})
    try:
        with Session(eng) as db:
            current = {f["name"]: f for f in feed_status(db)}.get("tw165")
            if current and current["age_days"] < min_age_days:
                return {"skipped": f"tw165 imported {current['age_days']} day(s) ago"}
            r = import_tw165(db)
            db.commit()
            return r
    finally:
        eng.dispose()


def run(refresh=None, import_kb=None, refresh_intel=None) -> dict:
    from app.kb_refresh import RefreshRefused
    from app.kb_refresh import refresh as default_refresh

    refresh = refresh or default_refresh
    import_kb = import_kb or _import_kb
    rec: dict = {"at": dt.datetime.now().isoformat(timespec="seconds"), "ok": True}
    try:
        rec["refresh"] = refresh()
    except RefreshRefused as e:
        rec["refresh"] = {"refused": str(e)}
    except Exception as e:  # noqa: BLE001 - a failed fetch must not stop the import step
        rec["ok"] = False
        rec["refresh"] = {"error": f"{type(e).__name__}: {e}"}
    try:
        rec["intel"] = refresh_intel() if refresh_intel else _refresh_intel()
    except Exception as e:  # noqa: BLE001 - intel failure must not stop the KB import
        rec["ok"] = False
        rec["intel"] = {"error": f"{type(e).__name__}: {e}"}
    try:
        rec["import"] = import_kb()
    except Exception as e:  # noqa: BLE001
        rec["ok"] = False
        rec["import"] = {"error": f"{type(e).__name__}: {e}"}
    return rec


def main() -> int:
    try:
        rec = run()
    except Exception:  # noqa: BLE001 - always leave a log line
        rec = {"at": dt.datetime.now().isoformat(timespec="seconds"), "ok": False, "crash": traceback.format_exc()}
    LOG.parent.mkdir(exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(json.dumps(rec, ensure_ascii=False))
    return 0 if rec["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
