"""Each documented weakness is tested twice: the attack works by default and fails when hardened."""
import hashlib
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from demobank import bank
from demobank.config import Settings
from demobank.main import create_app
from demobank.models import BankAccount
from demobank.seed import MULE_ACCOUNT, seed, write_files

API = "/api/v1"
both_modes = pytest.mark.parametrize("hardened", [False, True], ids=["vulnerable", "hardened"])


@pytest.fixture
def make(tmp_path):
    def _make(hardened=False):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        seed(engine)
        write_files(engine, tmp_path / "files")
        (tmp_path / "outside.txt").write_text("real host file")
        return TestClient(create_app(Settings(_env_file=None, HARDENED=hardened, FILES_DIR=tmp_path / "files"), engine))
    return _make


def _login(client, username="cust001", password="password123"):
    r = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    if r.status_code == 200:
        client.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    return r.status_code


def _transfer(client, amount, dest=MULE_ACCOUNT, source="ACC-100000"):
    return client.post(f"{API}/banking/transfer", json={"source_account": source, "destination_account": dest, "amount": amount})


def _set_balance(client, value, number="ACC-100000"):
    with Session(client.app.state.engine) as db:
        db.execute(BankAccount.__table__.update().where(BankAccount.account_number == number).values(balance=value))
        db.commit()


# --- normal use, both modes ---

@both_modes
def test_normal_customer_journey(make, hardened):
    c = make(hardened)
    assert c.get("/health").json()["hardened"] is hardened
    assert _login(c) == 200
    assert c.get(f"{API}/accounts").json()[0]["account_number"] == "ACC-100000"
    assert c.get(f"{API}/accounts/ACC-100000/balance").json()["owner"] == "Asha Rao"
    rows = c.get(f"{API}/statements/search", params={"q": ""}).json()
    assert len(rows) == 10 and set(rows[0]) == {"id", "created_at", "counterparty", "amount", "description"}
    assert c.get(f"{API}/statements/download", params={"file": "ACC-100000.csv"}).text.startswith("date,counterparty")


@both_modes
def test_login_is_required(make, hardened):
    c = make(hardened)
    assert _login(c, password="wrong") == 401
    assert _login(c, username="nobody") == 401
    for path in ("accounts", "accounts/ACC-100000/balance", "statements/search", "statements/download?file=x", "admin/users"):
        assert c.get(f"{API}/{path}").status_code == 401, path
    assert _transfer(c, 1).status_code == 401
    assert c.get(f"{API}/accounts", headers={"Authorization": "Bearer guess"}).status_code == 401


@both_modes
def test_admin_list_is_admin_only(make, hardened):
    c = make(hardened)
    _login(c)
    assert c.get(f"{API}/admin/users").status_code == 403
    _login(c, "bankadmin", "admin-demo-1")
    users = c.get(f"{API}/admin/users").json()
    assert len(users) == 62 and "password_hash" not in users[0]
    assert c.get(f"{API}/accounts/ACC-100001/balance").status_code == 200


@both_modes
def test_transfer_moves_money_and_checks_input(make, hardened):
    c = make(hardened)
    _login(c)
    _set_balance(c, 1000)
    r = _transfer(c, 100.25)
    assert r.status_code == 200 and r.json()["internal"] and float(r.json()["balance"]) == 899.75
    assert _transfer(c, 100, dest="ACC-MULE-9001").json()["internal"] is False
    assert _transfer(c, 5000).status_code == 400  # not enough money
    for bad in (0, -50, 1.234):
        assert _transfer(c, bad).status_code == 422
    assert _transfer(c, 1, dest="ACC-100000").status_code == 400
    assert _transfer(c, 1, source="ACC-100001").status_code == 404  # someone else's account
    with Session(c.app.state.engine) as db:
        balances = dict(db.execute(select(BankAccount.account_number, BankAccount.balance)).all())
    assert float(balances["ACC-100000"]) == 799.75 and float(balances[MULE_ACCOUNT]) == 100.25


# --- weaknesses ---

@both_modes
def test_cwe_89_sql_injection(make, hardened):
    c = make(hardened)
    _login(c)
    search = lambda q: c.get(f"{API}/statements/search", params={"q": q})  # noqa: E731
    boolean = search("' OR 1=1--")
    union = search("' UNION SELECT id, NULL, username, 0, password_hash FROM bank_users--")
    broken = search("'")
    if hardened:
        assert [r.json() for r in (boolean, union, broken)] == [[], [], []]
        assert search("%").json() == []  # wildcards are plain text too
    else:
        assert len(boolean.json()) == 600  # every customer's transactions
        assert any(r["counterparty"] == "bankadmin" and r["description"].startswith("$2") for r in union.json())
        assert broken.status_code == 500 and broken.json() == {"detail": "Database error"}
    assert c.get(f"{API}/accounts").status_code == 200  # still works afterwards


@both_modes
def test_cwe_307_no_login_limit(make, hardened):
    c = make(hardened)
    codes = [_login(c, password=f"guess{i}") for i in range(12)]
    if hardened:
        assert codes == [401] * bank.MAX_FAILS_PER_USER + [429] * (12 - bank.MAX_FAILS_PER_USER)
        assert _login(c) == 429  # the right password is refused too while locked
    else:
        assert codes == [401] * 12 and _login(c) == 200


@both_modes
def test_cwe_307_spraying_from_one_ip(make, hardened):
    c = make(hardened)
    codes = [_login(c, username=f"cust{i + 1:03d}", password="nope-nope") for i in range(30)]
    assert codes.count(429) == (30 - bank.MAX_FAILS_PER_IP if hardened else 0)


def test_login_limit_expires_and_own_login_does_not_reset_the_ip(make, monkeypatch):
    c = make(True)
    clock = [1000.0]
    monkeypatch.setattr(bank.time, "monotonic", lambda: clock[0])
    for i in range(bank.MAX_FAILS_PER_IP - 1):
        assert _login(c, username=f"cust{i + 10:03d}", password="nope-nope") == 401
    assert _login(c) == 200
    assert _login(c, username="cust050", password="nope-nope") == 401
    assert _login(c) == 429
    clock[0] += bank.LOGIN_WINDOW_S + 1
    assert _login(c) == 200


@both_modes
@pytest.mark.parametrize("path", ["../../etc/passwd", "../../../../../etc/passwd", "/etc/passwd"])
def test_cwe_22_path_traversal(make, hardened, path):
    c = make(hardened)
    _login(c)
    r = c.get(f"{API}/statements/download", params={"file": path})
    if hardened:
        assert r.status_code == 404
        assert c.get(f"{API}/statements/download", params={"file": "ACC-100001.csv"}).status_code == 404
    else:
        assert r.status_code == 200 and "fake file" in r.text


@pytest.mark.parametrize("path", ["../../../outside.txt", "..\\..\\..\\outside.txt", "C:/Windows/win.ini", "C:\\Windows\\win.ini",
                                  "\\\\127.0.0.1\\c$\\Windows\\win.ini", "a\x00b", "x" * 5000, "", "."])
def test_path_traversal_never_reaches_real_files(make, path):
    c = make()
    _login(c)
    assert c.get(f"{API}/statements/download", params={"file": path}).status_code == 404


@both_modes
def test_cwe_639_idor(make, hardened):
    c = make(hardened)
    _login(c)
    r = c.get(f"{API}/accounts/ACC-100001/balance")
    assert r.status_code == (404 if hardened else 200)


@both_modes
def test_cwe_799_no_transfer_limits(make, hardened):
    c = make(hardened)
    _login(c)
    _set_balance(c, 100000)
    assert _transfer(c, 30000).status_code == (403 if hardened else 200)
    codes = [_transfer(c, 9500).status_code for _ in range(4)]  # structuring: each one is under 10,000
    assert codes == ([200, 200, 403, 403] if hardened else [200] * 4)


@both_modes
def test_cwe_340_predictable_reset_token(make, hardened):
    c = make(hardened)
    guess = hashlib.md5(f"cust002:{datetime.now(timezone.utc):%Y-%m-%d}".encode()).hexdigest()[:8]
    confirm = lambda token: c.post(f"{API}/auth/password-reset/confirm",  # noqa: E731
                                   json={"username": "cust002", "token": token, "new_password": "attacker-1"}).status_code
    assert confirm(guess) == 400  # nothing was requested yet
    known = c.post(f"{API}/auth/password-reset/request", json={"username": "cust002"})
    unknown = c.post(f"{API}/auth/password-reset/request", json={"username": "nobody"})
    assert known.json() == unknown.json()
    assert confirm(guess) == (400 if hardened else 200)
    assert _login(c, "cust002", "attacker-1") == (401 if hardened else 200)


@both_modes
def test_reset_token_works_once_expires_and_ends_sessions(make, hardened, monkeypatch):
    c = make(hardened)
    clock = [1000.0]
    monkeypatch.setattr(bank.time, "monotonic", lambda: clock[0])
    _login(c)

    def reset():
        return c.post(f"{API}/auth/password-reset/confirm", json={"username": "cust001", "token": c.app.state.outbox["cust001"],
                                                                  "new_password": "new-password"}).status_code
    c.post(f"{API}/auth/password-reset/request", json={"username": "cust001"})
    assert reset() == 200 and reset() == 400
    assert c.get(f"{API}/accounts").status_code == 401
    c.post(f"{API}/auth/password-reset/request", json={"username": "cust001"})
    clock[0] += bank.RESET_TTL_S + 1
    assert reset() == 400
