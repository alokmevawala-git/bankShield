import os
import uuid

import pytest
from sqlalchemy import create_engine, text

# Set before the app is imported. Environment variables win over backend/.env, so tests never use the real token.
os.environ["INGEST_TOKEN"] = "test-only-ingest-token-0123456789abcdef"

INGEST_HEADERS = {"Authorization": f"Bearer {os.environ['INGEST_TOKEN']}"}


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
