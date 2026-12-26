"""The tests must not touch the user's own data (G45): the guard in conftest.py works, and the app uses the test schema and files."""
from pathlib import Path

import psycopg2
import pytest
from sqlalchemy import create_engine, text

from app.audit.digest import FOLDER, digest_file_of
from app.core.config import Settings, settings
from app.core.database import SessionLocal, engine
from tests.conftest import RUN

URL = settings.SQLALCHEMY_DATABASE_URI


def test_the_app_works_in_the_schema_of_this_run():
    with SessionLocal() as db:
        assert db.scalar(text("SELECT current_schema()")) == RUN
        assert db.scalar(text("SELECT 'audit_logs'::regclass::oid = to_regclass(:own)::oid"), {"own": f"{RUN}.audit_logs"})


@pytest.mark.parametrize("options", ["", "-csearch_path=public", "-csearch_path=test_x,public", "-csearch_path=test_x -csearch_path=public"])
def test_a_connection_to_the_real_tables_is_refused(monkeypatch, options):
    monkeypatch.setenv("PGOPTIONS", options)
    with pytest.raises(RuntimeError, match="real database"):
        create_engine(URL).connect()
    with pytest.raises(RuntimeError, match="real database"):
        psycopg2.connect(URL.replace("+psycopg2", ""))


def test_the_real_key_and_signature_file_are_not_used():
    digests = digest_file_of(engine)
    assert FOLDER not in digests.path.parents and digests.path == Path(settings.AUDIT_DIGEST_FILE)
    assert digests.can_sign
    real = Settings.model_config["env_file"]
    if Path(real).exists():
        assert settings.AUDIT_SIGNING_KEY not in Path(real).read_text(encoding="utf-8")
