import sys
from pathlib import Path

import pytest

from lab import runner

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import ingest_token  # noqa: E402


def _root(tmp_path, backend="SECRET_KEY=x\nINGEST_TOKEN=\n", bank="DEMOBANK_LISTEN_HOST=127.0.0.1"):
    for name, text in (("backend", backend), ("demobank", bank)):
        (tmp_path / name).mkdir()
        if text is not None:
            (tmp_path / name / ".env").write_text(text)
    return tmp_path


def test_creates_shares_keeps_and_rotates(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("INGEST_TOKEN", raising=False)
    root = _root(tmp_path)
    backend, bank = root / "backend" / ".env", root / "demobank" / ".env"
    messages = ingest_token.ensure(root)
    token = ingest_token.ingest_headers(root)["Authorization"].removeprefix("Bearer ")
    assert len(token) == 64 and token not in "".join(messages) + capsys.readouterr().out
    assert backend.read_text() == f"SECRET_KEY=x\nINGEST_TOKEN={token}\n"  # the empty line was filled, nothing else changed
    assert bank.read_text() == f"DEMOBANK_LISTEN_HOST=127.0.0.1\nDEMOBANK_INGEST_TOKEN={token}\n"
    assert ingest_token.ensure(root) == ["Ingestion token already set"]
    ingest_token.ensure(root, rotate=True)
    new = ingest_token.ingest_headers(root)["Authorization"].removeprefix("Bearer ")
    assert new != token and new in bank.read_text() and token not in backend.read_text() + bank.read_text()


def test_works_without_the_demo_bank_and_without_a_token(tmp_path, monkeypatch):
    monkeypatch.delenv("INGEST_TOKEN", raising=False)
    root = _root(tmp_path, bank=None)
    with pytest.raises(RuntimeError):
        ingest_token.ingest_headers(root)
    ingest_token.ensure(root)
    assert not (root / "demobank" / ".env").exists()


def test_live_replay_stops_without_a_token(tmp_path, monkeypatch):
    monkeypatch.delenv("INGEST_TOKEN", raising=False)
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    with pytest.raises(RuntimeError, match="ingestion token"):
        runner.replay_live([])
