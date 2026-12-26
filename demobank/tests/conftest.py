import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from demobank.config import Settings
from demobank.main import create_app
from demobank.seed import seed, write_files


@pytest.fixture
def make(tmp_path):
    """make(hardened, ...) returns a client for a fresh bank. Used without `with`, so no events are sent anywhere."""
    def _make(hardened=False, **settings):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        seed(engine)
        write_files(engine, tmp_path / "files")
        (tmp_path / "outside.txt").write_text("real host file")
        return TestClient(create_app(Settings(_env_file=None, HARDENED=hardened, FILES_DIR=tmp_path / "files", **settings), engine))
    return _make
