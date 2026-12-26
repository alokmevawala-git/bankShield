"""Connections to this computer must not lose 2 seconds on IPv6 (G51), whatever spelling the settings use."""
import pytest

from app.audit.digest import digest_file_from_settings
from app.core.config import settings


@pytest.mark.parametrize("server, host", [("localhost", "127.0.0.1"), ("127.0.0.1", "127.0.0.1"), ("db.example.com", "db.example.com")])
def test_localhost_is_reached_over_ipv4(monkeypatch, server, host):
    monkeypatch.setattr(settings, "POSTGRES_SERVER", server)
    assert f"@{host}:{settings.POSTGRES_PORT}/" in settings.SQLALCHEMY_DATABASE_URI


def test_both_spellings_use_the_same_digest_file(monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_DIGEST_FILE", "")
    names = set()
    for server in ("localhost", "127.0.0.1"):
        monkeypatch.setattr(settings, "POSTGRES_SERVER", server)
        names.add(digest_file_from_settings().path.name)
    assert names == {f"localhost-{settings.POSTGRES_PORT}-{settings.POSTGRES_DB}.jsonl"}
