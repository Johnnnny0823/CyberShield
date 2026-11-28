"""Database engine, session factory and tenant-scoping guard (ADR-003)."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker, with_loader_criteria

from app.config import get_settings


class Base(DeclarativeBase):
    pass


class TenantScoped:
    """Mixin marker: every model with this mixin has a NOT NULL tenant_id column."""

    pass


_engine = None
_SessionLocal: sessionmaker | None = None


def get_engine():
    global _engine, _SessionLocal
    if _engine is None:
        _engine = create_engine(get_settings().database_url, pool_pre_ping=True, future=True)
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    return _engine


def reset_engine() -> None:
    """Used by tests after changing settings."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None


def new_session() -> Session:
    get_engine()
    assert _SessionLocal is not None
    return _SessionLocal()


def bind_tenant(session: Session, tenant_id) -> None:
    """Activate both tenant guards for this session:
    1. ORM-level criteria added to every SELECT on TenantScoped models.
    2. PostgreSQL RLS via the transaction-local setting app.tenant_id (policies in migration 0002).
    """
    session.info["tenant_id"] = tenant_id
    session.execute(text("SELECT set_config('app.tenant_id', :t, false)"), {"t": str(tenant_id)})


@event.listens_for(Session, "do_orm_execute")
def _add_tenant_criteria(execute_state):
    tenant_id = execute_state.session.info.get("tenant_id")
    if tenant_id is None or not execute_state.is_select:
        return
    models = [m.class_ for m in Base.registry.mappers if issubclass(m.class_, TenantScoped)]
    execute_state.statement = execute_state.statement.options(
        *[with_loader_criteria(cls, cls.tenant_id == tenant_id, include_aliases=True) for cls in models]
    )


@event.listens_for(Session, "after_begin")
def _reapply_rls_setting(session, transaction, connection):
    # set_config(..., false) is session-level on the connection; pooled connections must be
    # reset so a previous request's tenant never leaks. Re-apply or clear on every transaction.
    tenant_id = session.info.get("tenant_id")
    connection.execute(
        text("SELECT set_config('app.tenant_id', :t, false)"),
        {"t": str(tenant_id) if tenant_id is not None else ""},
    )


def get_db() -> Iterator[Session]:
    session = new_session()
    try:
        yield session
    finally:
        session.close()


@contextmanager
def session_scope() -> Iterator[Session]:
    session = new_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
