import bcrypt
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from demobank.config import Settings
from demobank.main import create_app
from demobank.models import BankAccount, BankTransaction, BankUser
from demobank.seed import MULE_ACCOUNT, N_CUSTOMERS, WEAK_PASSWORDS, seed
from lab.actors import load_scenario


@pytest.fixture
def engine():
    e = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    seed(e)
    return e


def _settings(**kw):
    return Settings(_env_file=None, **kw)


def test_health(engine):
    r = TestClient(create_app(_settings(), engine)).get("/health")
    assert r.status_code == 200 and r.json()["service"] == "demobank" and "vulnerable" in r.json()["warning"]


def test_binds_to_loopback_by_default(monkeypatch):
    monkeypatch.delenv("DEMOBANK_LISTEN_HOST", raising=False)
    assert _settings().LISTEN_HOST == "127.0.0.1"
    assert _settings(LISTEN_HOST="192.168.56.10").LISTEN_HOST == "192.168.56.10"


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "8.8.8.8"])
def test_refuses_wide_or_public_addresses(host):
    with pytest.raises(ValidationError):
        _settings(LISTEN_HOST=host)


def test_refuses_any_other_database():
    with pytest.raises(ValidationError):
        _settings(POSTGRES_DB="bankshield")


def test_seed_matches_the_lab_roster(engine):
    with Session(engine) as db:
        row = db.execute(select(BankUser.username, BankAccount.account_number).join(BankAccount, BankAccount.user_id == BankUser.id)
                         .where(BankUser.username == "cust060")).one()
        assert row == ("cust060", "ACC-100059")
        assert db.scalar(select(func.count()).select_from(BankTransaction)) == N_CUSTOMERS * 10
        user = db.scalar(select(BankUser).where(BankUser.username == "cust001"))
        assert bcrypt.checkpw(WEAK_PASSWORDS[0].encode(), user.password_hash.encode())
    assert load_scenario("C4")["steps"][0]["event"]["metadata"]["destination_account"] == MULE_ACCOUNT


def test_seed_keeps_existing_data_unless_reset(engine):
    with Session(engine) as db:
        db.execute(BankAccount.__table__.update().values(balance=1))
        db.commit()
        assert seed(engine) == N_CUSTOMERS + 2
        assert db.scalar(select(func.max(BankAccount.balance))) == 1
        db.rollback()
    seed(engine, reset=True)
    with Session(engine) as db:
        assert db.scalar(select(func.max(BankAccount.balance))) > 1
