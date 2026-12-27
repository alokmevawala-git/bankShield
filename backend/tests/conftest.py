"""The tests never touch the data of the database in backend/.env. Each run works in a PostgreSQL schema of its own on that
server, set up by seed.py and dropped afterwards, so several runs can go on at the same time."""
import ipaddress
import os
import re
import secrets
import tempfile
import uuid
from pathlib import Path

import psycopg2
import pytest
from sqlalchemy import create_engine, text

RUN = f"test_{uuid.uuid4().hex[:12]}"
_files = tempfile.TemporaryDirectory(prefix="bankshield-tests-")

# Set before the app is imported. Environment variables win over backend/.env, so tests never use the real keys and files.
os.environ["INGEST_TOKEN"] = "test-only-ingest-token-0123456789abcdef"
os.environ["SECRET_KEY"] = "test-only-login-key-0123456789abcdef"
os.environ["AUDIT_SIGNING_KEY"] = secrets.token_hex(32)
os.environ["AUDIT_DIGEST_FILE"] = str(Path(_files.name) / "audit.jsonl")
# Read by the PostgreSQL client library for every connection: tables are looked up and created in this schema only.
os.environ["PGOPTIONS"] = f"-csearch_path={RUN}"

_connect = psycopg2.connect


def _connect_to_test_schema_only(*args, **kwargs):
    """The guard: SQLAlchemy and direct calls both come through here. A connection that would see the real tables is refused."""
    connection = _connect(*args, **kwargs)
    if not re.fullmatch(r"-csearch_path=test_\w+", connection.get_dsn_parameters().get("options", "")):
        connection.close()
        raise RuntimeError("A test tried to open the real database. Use the app's engine or the `schema` fixture.")
    return connection


psycopg2.connect = _connect_to_test_schema_only

INGEST_HEADERS = {"Authorization": f"Bearer {os.environ['INGEST_TOKEN']}"}


def session(username, role=None):
    """Header of a logged-in user, without the second factor that a real login needs. test_auth.py tests the login itself."""
    from app.core.security import create_access_token
    return {"Authorization": f"Bearer {create_access_token(subject=username, role=role or username)}"}


def new_address(prefix="2001:db8"):
    """One that no other test used: the tests of a run share a database, and the engine would join their alerts.
    Spelled as the app stores it: without leading zeros."""
    h = uuid.uuid4().hex
    return str(ipaddress.ip_address(f"{prefix}:{h[:4]}:{h[4:8]}:{h[8:12]}::1"))


@pytest.fixture(scope="session", autouse=True)
def database():
    """Creates and seeds the schema of this run. Also drops schemas of runs that were killed: a running one holds a lock."""
    from app.core.config import settings
    admin = create_engine(settings.SQLALCHEMY_DATABASE_URI, isolation_level="AUTOCOMMIT")
    lock = text("SELECT pg_try_advisory_lock(hashtext(:run))")
    with admin.connect() as c:
        c.execute(text("SET lock_timeout = '10s'"))  # a connection left open by a test must not block the end for ever
        for name in c.scalars(text(r"SELECT nspname FROM pg_namespace WHERE nspname ~ '^test_[0-9a-f]{12}(_|$)'")).all():
            run = {"run": name[:len(RUN)]}
            if c.scalar(lock, run):
                c.execute(text(f"DROP SCHEMA IF EXISTS {name} CASCADE"))
                c.execute(text("SELECT pg_advisory_unlock(hashtext(:run))"), run)
        assert c.scalar(lock, {"run": RUN})
        c.execute(text(f"CREATE SCHEMA {RUN}"))
        from app.core.database import engine
        from seed import init_db
        try:
            init_db()
            yield
        finally:
            engine.dispose()
            c.execute(text(f"DROP SCHEMA {RUN} CASCADE"))
    admin.dispose()


@pytest.fixture(autouse=True)
def no_old_attempts():
    from app.auth import attempts
    for limiter in attempts.ALL:
        limiter.clear()


@pytest.fixture
def schema():
    """An engine on a new, empty PostgreSQL schema that is dropped afterwards."""
    from app.core.config import settings
    url = settings.SQLALCHEMY_DATABASE_URI
    name = f"{RUN}_{uuid.uuid4().hex[:12]}"
    admin = create_engine(url)
    with admin.begin() as c:
        c.execute(text(f"CREATE SCHEMA {name}"))
    engine = create_engine(url, connect_args={"options": f"-csearch_path={name}"})
    yield engine
    engine.dispose()
    with admin.begin() as c:
        c.execute(text(f"DROP SCHEMA {name} CASCADE"))
    admin.dispose()
