"""Test fixtures. Integration tests run against the real PostgreSQL test database (ADR-002)."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]


def _to_test_db(url: str) -> str:
    return re.sub(r"/cybershield(\?|$)", r"/cybershield_test\1", url)


# Must happen before importing the app.
from app.config import get_settings  # noqa: E402

_base = get_settings()
os.environ["CS_DATABASE_URL"] = _to_test_db(_base.database_url)
os.environ["CS_ADMIN_DATABASE_URL"] = _to_test_db(_base.admin_database_url)
os.environ["CS_MIGRATION_URL"] = os.environ["CS_ADMIN_DATABASE_URL"]
os.environ["CS_COOKIE_SECURE"] = "false"
os.environ["CS_FEDERATION_NODE_URLS"] = ""  # tests use in-process nodes
os.environ["CS_MFA_ENCRYPTION_KEY"] = "dGVzdC1vbmx5LWtleS0zMi1ieXRlcy0tLS0tLS0tLS0"  # test-only 32 bytes
os.environ.setdefault("CS_SCAN_WORKSPACE_ROOTS", str(BACKEND / "tests" / "workspaces"))
get_settings.cache_clear()

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.db import reset_engine  # noqa: E402
from app.models import Membership, Tenant, User  # noqa: E402
from app.security import hash_password  # noqa: E402

ADMIN_URL = os.environ["CS_ADMIN_DATABASE_URL"]
PASSWORD = "correct horse battery staple"


@pytest.fixture(scope="session")
def admin_engine():
    eng = create_engine(ADMIN_URL, future=True)
    with eng.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
        c.execute(text("GRANT USAGE ON SCHEMA public TO cs_app"))
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, check=True, env={**os.environ})
    subprocess.run([sys.executable, "-m", "app.cli", "kb-import"], cwd=BACKEND, check=True, env={**os.environ})
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def clean_db(request, admin_engine):
    if "nodb" in request.keywords:
        yield
        return
    with admin_engine.begin() as c:
        tables = (
            c.execute(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'alembic_version' AND tablename NOT LIKE 'kb_%'"
                )
            )
            .scalars()
            .all()
        )
        c.execute(text(f"TRUNCATE {', '.join(tables)} RESTART IDENTITY CASCADE"))
    reset_engine()
    get_settings.cache_clear()
    yield


@pytest.fixture
def admin_session(admin_engine):
    with Session(admin_engine) as s:
        yield s


def make_user(
    admin_engine, tenant_name: str, role: str = "owner", email: str | None = None, data_origin: str = "synthetic"
):
    with Session(admin_engine) as s:
        tenant = Tenant(name=tenant_name, data_origin=data_origin)
        user = User(
            email=email or f"{role}@{re.sub(r'\W', '', tenant_name).lower()}.test",
            display_name=f"{role} of {tenant_name}",
            password_hash=hash_password(PASSWORD),
        )
        s.add_all([tenant, user])
        s.flush()
        s.add(Membership(user_id=user.id, tenant_id=tenant.id, role=role))
        s.commit()
        return tenant.id, user.id, user.email


def add_member(admin_engine, tenant_id, role: str, email: str):
    with Session(admin_engine) as s:
        user = User(email=email, display_name=email, password_hash=hash_password(PASSWORD))
        s.add(user)
        s.flush()
        s.add(Membership(user_id=user.id, tenant_id=tenant_id, role=role))
        s.commit()
        return user.id


def login(email: str, password: str = PASSWORD) -> TestClient:
    from app.main import create_app

    client = TestClient(create_app())
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = client.cookies.get("cs_csrf")
    return client


@pytest.fixture
def tenant_a(admin_engine):
    tid, uid, email = make_user(admin_engine, "Alpha Co")
    return {"tenant_id": tid, "user_id": uid, "email": email, "client": login(email)}


@pytest.fixture
def tenant_b(admin_engine):
    tid, uid, email = make_user(admin_engine, "Beta Co")
    return {"tenant_id": tid, "user_id": uid, "email": email, "client": login(email)}
