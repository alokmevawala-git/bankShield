"""Login with a second factor, sessions and guessing (P6.4). Every test has its own database."""
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
import pytest
from fastapi.testclient import TestClient
from jose import jwt
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.auth import attempts, sessions, totp
from app.core.config import PUBLIC_KEY, is_weak_key, settings
from app.core.database import Base, get_db
from app.core.migrate import upgrade_database
from app.core.security import create_access_token, create_mfa_token
from app.main import app
from app.models.audit import AuditLog
from app.models.user import RefreshToken, User
from tests.conftest import session

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import console_session  # noqa: E402
import mfa  # noqa: E402

AUTH = "/api/v1/auth"
PASSWORD = "correct horse battery"
HASH = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(4)).decode()  # weak and fast, only for these tests
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238, appendix B


@pytest.fixture(autouse=True)
def fast_check_of_unknown_users(monkeypatch):
    monkeypatch.setattr("app.core.security._UNKNOWN_USER", HASH)


def add_users(make_db):
    with make_db() as db:
        db.add_all(User(username=n, email=f"{n}@example.com", hashed_password=HASH, role="analyst") for n in ("ann", "bob"))
        db.commit()


@pytest.fixture
def make_db(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    make = sessionmaker(bind=engine, autoflush=False)

    def override():
        with make() as db:
            yield db
    monkeypatch.setitem(app.dependency_overrides, get_db, override)
    add_users(make)
    return make


@pytest.fixture
def clock(monkeypatch):
    """Moves the time of the codes, so that a test need not wait for the next one."""
    now = [time.time()]
    monkeypatch.setattr(totp.time, "time", lambda: now[0])
    return now


@pytest.fixture
def client(make_db, clock):
    return TestClient(app, client=("192.0.2.70", 5000))


def password(client, user="ann", word=PASSWORD):
    return client.post(f"{AUTH}/login", json={"username": user, "password": word})


def code(secret, clock, steps=0):
    return totp.code_at(secret, int(clock[0] // 30) + steps)


def verify(client, mfa_token, code):
    return client.post(f"{AUTH}/mfa/verify", json={"mfa_token": mfa_token, "code": code})


def enrol(client, clock, user="ann"):
    """First login. Returns the secret; the clock is moved on, so the next code is a new one."""
    ticket = password(client, user).json()["mfa_token"]
    secret = client.post(f"{AUTH}/mfa/setup", json={"mfa_token": ticket}).json()["secret"]
    assert verify(client, ticket, code(secret, clock)).status_code == 200
    clock[0] += 30
    return secret


def refresh(client, token=None):
    if token:
        client.cookies.clear()
        return client.post(f"{AUTH}/session/refresh", headers={"Cookie": f"bankshield_refresh={token}"})
    return client.post(f"{AUTH}/session/refresh")


def actions(make_db):
    with make_db() as db:
        return [(a.action, a.result) for a in db.query(AuditLog).order_by(AuditLog.id)]


# ---------------------------------------------------------------- codes
@pytest.mark.parametrize("moment,expected", [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"),
                                             (2000000000, "279037"), (20000000000, "353130")])
def test_codes_match_the_standard(moment, expected):
    assert totp.code_at(RFC_SECRET, moment // 30) == expected


def test_a_code_works_for_one_step_around_now_and_only_once():
    now = 1_800_000_000
    step = now // 30
    for offset, good in ((-2, False), (-1, True), (0, True), (1, True), (2, False)):
        found = totp.matching_step(RFC_SECRET, totp.code_at(RFC_SECRET, step + offset), None, now)
        assert found == (step + offset if good else None)
    assert totp.matching_step(RFC_SECRET, totp.code_at(RFC_SECRET, step), step, now) is None
    assert totp.matching_step(RFC_SECRET, totp.code_at(RFC_SECRET, step - 1), step, now) is None


def test_the_secret_is_encrypted_with_the_login_key(monkeypatch):
    stored = totp.encrypt(RFC_SECRET)
    assert RFC_SECRET not in stored and totp.decrypt(stored) == RFC_SECRET and len(stored) <= 255
    monkeypatch.setattr(settings, "SECRET_KEY", "another-login-key-0123456789abcdefgh")
    with pytest.raises(Exception):
        totp.decrypt(stored)


# ---------------------------------------------------------------- login
def test_first_login_sets_up_the_second_factor(client, clock, make_db):
    r = password(client)
    assert r.status_code == 200 and r.json()["mfa"] == "setup" and "access_token" not in r.text and "set-cookie" not in r.headers
    ticket = r.json()["mfa_token"]
    assert verify(client, ticket, "123456").status_code == 409  # nothing set up yet
    r = client.post(f"{AUTH}/mfa/setup", json={"mfa_token": ticket})
    secret = r.json()["secret"]
    assert r.json()["uri"] == f"otpauth://totp/BankShield:ann?secret={secret}&issuer=BankShield" and r.headers["cache-control"] == "no-store"
    r = verify(client, ticket, code(secret, clock))
    assert r.status_code == 200 and r.json()["username"] == "ann" and r.json()["role"] == "analyst"
    me = client.get(f"{AUTH}/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.json()["username"] == "ann" and "totp" not in me.text
    with make_db() as db:
        assert secret not in db.query(User).filter_by(username="ann").one().totp_secret
    assert actions(make_db) == [("AUTH_PASSWORD_ACCEPTED", "SUCCESS"), ("AUTH_MFA_ENROLLED", "SUCCESS"), ("AUTH_LOGIN", "SUCCESS")]


def test_later_logins_need_a_new_code(client, clock):
    secret = enrol(client, clock)
    r = password(client)
    assert r.json()["mfa"] == "code"
    ticket = r.json()["mfa_token"]
    assert client.post(f"{AUTH}/mfa/setup", json={"mfa_token": ticket}).status_code == 409  # the password alone cannot replace the app
    assert verify(client, ticket, code(secret, clock, -1)).status_code == 401  # used at enrolment
    now = code(secret, clock)
    assert verify(client, ticket, now).status_code == 200
    assert verify(client, password(client).json()["mfa_token"], now).status_code == 401


def test_a_secret_shown_earlier_to_someone_else_does_not_count(client, clock):
    """Somebody with the password opens the setup first. The owner gets a new secret."""
    first, second = (client.post(f"{AUTH}/mfa/setup", json={"mfa_token": password(client).json()["mfa_token"]}).json()["secret"] for _ in range(2))
    assert first != second
    assert verify(client, password(client).json()["mfa_token"], code(first, clock)).status_code == 401


@pytest.mark.parametrize("user,word", [("ann", "wrong"), ("nobody", PASSWORD), ("", ""), ("ann", "")])
def test_wrong_password_and_unknown_user_look_the_same(client, user, word):
    r = password(client, user, word)
    assert r.status_code == 401 and r.json()["detail"] == "Incorrect username or password"


def test_a_disabled_user_cannot_log_in_nor_go_on(client, clock, make_db):
    secret = enrol(client, clock)
    ticket = password(client).json()["mfa_token"]
    with make_db() as db:
        db.query(User).filter_by(username="ann").update({"is_active": False})
        db.commit()
    assert password(client).status_code == 401 and verify(client, ticket, code(secret, clock)).status_code == 401 and refresh(client).status_code == 401


def test_tokens_cannot_be_used_for_something_else(client, clock):
    enrol(client, clock)
    ticket, access = password(client).json()["mfa_token"], create_access_token("ann", "analyst")
    old = jwt.encode({"sub": "ann", "role": "analyst", "exp": time.time() + 60}, settings.SECRET_KEY, "HS256")  # from before P6.4
    forged = jwt.encode({"sub": "ann", "typ": "access", "exp": time.time() + 60}, PUBLIC_KEY, "HS256")
    expired = create_access_token("ann", "analyst", timedelta(seconds=-1))
    # Only HS256 counts. The known flaw of python-jose (PYSEC-2026-4298) needs a server that accepts more than one method.
    other_method = jwt.encode({"sub": "ann", "typ": "access", "exp": time.time() + 60}, settings.SECRET_KEY, "HS512")
    unsigned = "eyJhbGciOiJub25lIn0." + access.split(".")[1] + "."  # {"alg":"none"}
    for token in (ticket, old, forged, expired, other_method, unsigned, "x"):
        assert client.get(f"{AUTH}/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    for token in (access, "x", create_mfa_token("nobody")):
        assert verify(client, token, "123456").status_code == 401 and client.post(f"{AUTH}/mfa/setup", json={"mfa_token": token}).status_code == 401


@pytest.mark.parametrize("bad", ["12345", "1234567", "12345a", "١٢٣٤٥٦", "123456\n", ""])
def test_a_code_is_six_digits(client, bad):
    assert verify(client, password(client).json()["mfa_token"], bad).status_code == 422


# ---------------------------------------------------------------- guessing
def test_passwords_cannot_be_guessed_fast(client):
    assert [password(client, word=f"w{i}").status_code for i in range(6)] == [401] * 5 + [429]
    r = password(client)  # not even the right one, or the limit would tell when it was found
    assert r.status_code == 429 and 0 < int(r.headers["retry-after"]) <= 300
    assert password(client, "bob").status_code == 200
    assert password(TestClient(app, client=("192.0.2.71", 5000))).status_code == 200  # the owner, elsewhere, is not locked out


def test_many_users_from_one_address_are_limited(client):
    codes = [password(client, f"user{i}", "x").status_code for i in range(31)]
    assert codes == [401] * 30 + [429]


def test_successful_logins_are_not_counted(client):
    assert {password(client).status_code for _ in range(40)} == {200}


def test_codes_cannot_be_guessed_fast(client, clock):
    secret = enrol(client, clock)
    wrong = f"{(int(code(secret, clock)) + 500_000) % 1_000_000:06d}"
    for address in range(5):  # from different addresses and with new passwords checks each time
        c = TestClient(app, client=(f"192.0.2.{80 + address}", 5000))
        assert verify(c, password(c).json()["mfa_token"], wrong).status_code == 401
    assert verify(client, password(client).json()["mfa_token"], code(secret, clock)).status_code == 429


def test_attempts_expire_and_parallel_ones_are_all_counted(monkeypatch):
    limiter, now = attempts.AttemptLimiter(3, 60), [0.0]
    with ThreadPoolExecutor(8) as pool:
        assert sorted(pool.map(lambda _: limiter.begin("k") == 0, range(20))).count(True) == 3
    monkeypatch.setattr(attempts.time, "monotonic", lambda: now[0])
    limiter.clear()
    assert [limiter.begin("k") for _ in range(4)] == [0, 0, 0, 60]
    now[0] = 61
    assert limiter.begin("k") == 0
    monkeypatch.setattr(limiter, "MAX_KEYS", 100)
    for i in range(500):
        now[0] += 1
        limiter.begin(i)
    assert len(limiter._attempts) <= 101


# ---------------------------------------------------------------- sessions
def test_the_refresh_token_is_out_of_reach_for_scripts(client, clock, make_db):
    ticket = password(client).json()["mfa_token"]
    secret = client.post(f"{AUTH}/mfa/setup", json={"mfa_token": ticket}).json()["secret"]
    r = verify(client, ticket, code(secret, clock))
    cookie = r.headers["set-cookie"]
    assert re.search(r"HttpOnly", cookie) and "SameSite=strict" in cookie and "Path=/api/v1/auth/session" in cookie
    token = client.cookies["bankshield_refresh"]
    assert token not in r.text
    with make_db() as db:
        assert db.query(RefreshToken).one().token_hash != token
    https = TestClient(app, base_url="https://testserver", client=("192.0.2.70", 5000))
    clock[0] += 30
    assert "Secure" in verify(https, password(https).json()["mfa_token"], code(secret, clock)).headers["set-cookie"]


def test_a_refresh_token_works_once_and_a_second_use_ends_the_session(client, clock, make_db):
    enrol(client, clock)
    stolen = client.cookies["bankshield_refresh"]
    r = refresh(client)
    assert r.status_code == 200 and client.get(f"{AUTH}/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).status_code == 200
    assert client.cookies["bankshield_refresh"] != stolen
    assert refresh(client).status_code == 200  # the replacement was used, so it had arrived
    current = client.cookies["bankshield_refresh"]
    assert refresh(client, stolen).status_code == 401
    assert refresh(client, current).status_code == 401  # thief or owner: nobody can go on
    assert actions(make_db)[-1] == ("AUTH_REFRESH_REUSED", "DENIED") and actions(make_db).count(("AUTH_REFRESH_REUSED", "DENIED")) == 1


def test_a_lost_answer_does_not_end_the_session_but_two_users_of_it_do(client, clock, make_db):
    """A page reloaded during a refresh never gets the new token. Seen in the browser."""
    enrol(client, clock)
    first = client.cookies["bankshield_refresh"]
    assert refresh(client, first).status_code == 200
    lost = client.cookies["bankshield_refresh"]
    assert refresh(client, first).status_code == 200 and refresh(client, first).status_code == 200
    current = client.cookies["bankshield_refresh"]
    assert ("AUTH_REFRESH_REUSED", "DENIED") not in actions(make_db)
    assert refresh(client, lost).status_code == 401  # it was not lost: someone else has it
    assert refresh(client, current).status_code == 401 and actions(make_db)[-1] == ("AUTH_REFRESH_REUSED", "DENIED")


def test_an_old_token_does_not_work_after_30_seconds(client, clock, make_db):
    enrol(client, clock)
    first = client.cookies["bankshield_refresh"]
    refresh(client)
    with make_db() as db:
        db.query(RefreshToken).filter(RefreshToken.used_at.isnot(None)).update({"used_at": datetime.now(timezone.utc) - timedelta(seconds=31)})
        db.commit()
    current = client.cookies["bankshield_refresh"]
    assert refresh(client, first).status_code == 401 and refresh(client, current).status_code == 401


def test_sessions_end(client, clock, make_db):
    enrol(client, clock)

    def age(**values):
        with make_db() as db:
            db.query(RefreshToken).filter(RefreshToken.used_at.is_(None)).update(values)
            db.commit()
    now = datetime.now(timezone.utc)
    age(session_ends_at=now + timedelta(minutes=5))
    assert refresh(client).status_code == 200
    with make_db() as db:  # refreshing never makes the session longer
        last = db.query(RefreshToken).filter(RefreshToken.used_at.is_(None)).one()
        assert sessions._utc(last.expires_at) <= now + timedelta(minutes=5)
    age(expires_at=now - timedelta(seconds=1))
    assert refresh(client).status_code == 401


def test_logout_ends_the_session(client, clock, make_db):
    enrol(client, clock)
    token = client.cookies["bankshield_refresh"]
    r = client.post(f"{AUTH}/session/logout")
    assert r.status_code == 204 and "bankshield_refresh" not in client.cookies
    assert refresh(client, token).status_code == 401 and actions(make_db)[-1] == ("AUTH_LOGOUT", "SUCCESS")
    assert client.post(f"{AUTH}/session/logout").status_code == 204  # again: nothing to do
    assert refresh(client).status_code == 401 and refresh(client, "made-up").status_code == 401


def test_parallel_use_of_one_code_or_token_leaves_one_session(schema, monkeypatch, clock):
    """On PostgreSQL, because it depends on row locks."""
    upgrade_database(schema)
    make = sessionmaker(bind=schema, autoflush=False)

    def override():
        with make() as db:
            yield db
    monkeypatch.setitem(app.dependency_overrides, get_db, override)
    add_users(make)
    client = TestClient(app, client=("192.0.2.70", 5000))
    secret = enrol(client, clock)
    token, ticket, now = client.cookies["bankshield_refresh"], password(client).json()["mfa_token"], code(secret, clock)
    with ThreadPoolExecutor(4) as pool:
        assert sorted(pool.map(lambda _: verify(TestClient(app), ticket, now).status_code, range(4))) == [200, 401, 401, 401]
        assert set(pool.map(lambda _: refresh(TestClient(app), token).status_code, range(4))) == {200}
    with make() as db:
        live = [t.family for t in db.query(RefreshToken).filter(RefreshToken.used_at.is_(None), RefreshToken.revoked.is_(False))]
        assert len(live) == len(set(live)) == 2  # one of enrol() and one of the login with the code


# ---------------------------------------------------------------- the key and the command line
def test_the_server_does_not_start_with_a_weak_key(monkeypatch):
    assert is_weak_key("") and is_weak_key("short") and is_weak_key(PUBLIC_KEY) and not is_weak_key(settings.SECRET_KEY)
    monkeypatch.setattr(settings, "SECRET_KEY", PUBLIC_KEY)
    with pytest.raises(RuntimeError, match="mfa.py key"):
        with TestClient(app):
            pass


def test_the_command_replaces_only_a_weak_key_and_never_prints_it(tmp_path):
    env = tmp_path / "backend" / ".env"
    env.parent.mkdir()
    for old in ("SECRET_KEY=\n", f'SECRET_KEY="{PUBLIC_KEY}"\nOTHER=1\n', "OTHER=1\n"):
        env.write_text(old)
        message = mfa.ensure_key(tmp_path)
        key = mfa._read(env, "SECRET_KEY")
        assert not is_weak_key(key) and key not in message
        assert mfa.ensure_key(tmp_path) == "Login key already set" and mfa._read(env, "SECRET_KEY") == key


def test_reset_after_a_lost_phone(client, clock, make_db):
    enrol(client, clock)
    with make_db() as db:
        assert "ann" in mfa.reset("ann", db)
        with pytest.raises(SystemExit):
            mfa.reset("nobody", db)
    assert refresh(client).status_code == 401 and password(client).json()["mfa"] == "setup"
    assert ("AUTH_MFA_RESET", "SUCCESS") in actions(make_db)


def test_the_simulations_can_read_their_results():
    client = TestClient(app)
    assert client.get(f"{AUTH}/me", headers=console_session.analyst_headers()).json()["username"] == "analyst"
    assert client.get("/api/v1/audit", headers=console_session.analyst_headers()).status_code == 403
    assert client.get(f"{AUTH}/me", headers=session("manager")).json()["role"] == "manager"
