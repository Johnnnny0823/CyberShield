"""E2E test server: resets the dedicated cybershield_e2e database, seeds demo data, then runs the API and
a scan worker thread in one process. NEVER point this at a database you care about — it drops the schema.

  CS_DEMO_PASSWORD=... uv run python scripts/e2e_server.py --port 8010
"""

import argparse
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from app.config import get_settings  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8010)
    args = p.parse_args()
    base = get_settings()
    app_url = re.sub(r"/cybershield(\?|$)", r"/cybershield_e2e\1", base.database_url)
    admin_url = re.sub(r"/cybershield(\?|$)", r"/cybershield_e2e\1", base.admin_database_url)
    if not app_url.endswith("cybershield_e2e") or not admin_url.endswith("cybershield_e2e"):
        sys.exit("refusing to run: e2e database URL could not be derived")
    os.environ.update(
        {
            "CS_DATABASE_URL": app_url,
            "CS_ADMIN_DATABASE_URL": admin_url,
            "CS_MIGRATION_URL": admin_url,
            "CS_COOKIE_SECURE": "false",
            "CS_SCAN_TIMEOUT_SECONDS": "60",
            "CS_FEDERATION_NODE_URLS": "",
            # E2E-only key so two-step verification can be exercised (never used outside cybershield_e2e)
            "CS_MFA_ENCRYPTION_KEY": "ZTJlLW9ubHkta2V5LTMyLWJ5dGVzLWxvbmctLS0tLS0",
        }
    )
    os.environ.setdefault("CS_DEMO_PASSWORD", "e2e-demo-password-not-secret")
    get_settings.cache_clear()

    from sqlalchemy import create_engine, text

    eng = create_engine(admin_url)
    with eng.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
        c.execute(text("GRANT USAGE ON SCHEMA public TO cs_app"))
    eng.dispose()
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, check=True, env=os.environ)
    subprocess.run([sys.executable, "-m", "app.cli", "kb-import"], cwd=BACKEND, check=True, env=os.environ)
    subprocess.run([sys.executable, "-m", "app.cli", "seed-demo"], cwd=BACKEND, check=True, env=os.environ)

    from app.worker import process_one

    def worker_loop():
        while True:
            if not process_one():
                time.sleep(1)

    threading.Thread(target=worker_loop, daemon=True).start()
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
