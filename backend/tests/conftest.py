import os
import uuid

import pytest
from sqlalchemy import create_engine, text

# Set before the app is imported. Environment variables win over backend/.env, so tests never use the real token.
os.environ["INGEST_TOKEN"] = "test-only-ingest-token-0123456789abcdef"
os.environ["SECRET_KEY"] = "test-only-login-key-0123456789abcdef"

INGEST_HEADERS = {"Authorization": f"Bearer {os.environ['INGEST_TOKEN']}"}


def session(username, role=None):
    """Header of a logged-in user. The tests use the real local database, so they never log in there: that would register a
    second factor for its accounts and lock their owner out. test_auth.py tests the login on databases of its own."""
    from app.core.security import create_access_token
    return {"Authorization": f"Bearer {create_access_token(subject=username, role=role or username)}"}


def new_address(prefix="2001:db8"):
    """One that no earlier test run used. The local database remembers them, and the engine would join the alerts of both runs."""
    h = uuid.uuid4().hex
    return f"{prefix}:{h[:4]}:{h[4:8]}:{h[8:12]}::1"


@pytest.fixture(autouse=True)
def no_old_attempts():
    from app.auth import attempts
    for limiter in attempts.ALL:
        limiter.clear()


@pytest.fixture
def schema():
    """An engine on a new, empty PostgreSQL schema that is dropped afterwards."""
    from app.core.config import settings
    # On Windows a connection to "localhost" can lose 2 seconds on IPv6 first.
    url = settings.SQLALCHEMY_DATABASE_URI.replace("@localhost:", "@127.0.0.1:")
    name = f"test_{uuid.uuid4().hex}"
    admin = create_engine(url)
    with admin.begin() as c:
        c.execute(text(f"CREATE SCHEMA {name}"))
    engine = create_engine(url, connect_args={"options": f"-csearch_path={name}"})
    yield engine
    engine.dispose()
    with admin.begin() as c:
        c.execute(text(f"DROP SCHEMA {name} CASCADE"))
    admin.dispose()
