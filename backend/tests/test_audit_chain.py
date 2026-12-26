"""Tamper-evident audit log (X2): every way to change the log is found, and normal use never looks like tampering."""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, insert, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import app.models  # noqa: F401
from app.audit.chain import GENESIS, row_hash
from app.audit.digest import DigestFile
from app.audit.verify import accept, verify
from app.core.database import Base, get_db
from app.core.migrate import _config, upgrade_database
from app.main import app as api
from tests.conftest import session
from app.models.audit import AuditLog
from app.models.user import User
from app.services.audit_service import record_audit_event

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import audit_log  # noqa: E402

KEY, OTHER_KEY = "11" * 32, "22" * 32  # test only
T = AuditLog.__table__


def entry(n=0, **values):
    return AuditLog(**{"actor_username": "manager", "action": "AUTH_LOGIN", "resource": f"/x/{n}", "result": "SUCCESS",
                       "ip_address": "192.0.2.1", "details": {"n": n}, **values})


@pytest.fixture(params=["sqlite", "postgresql"])
def log(request, tmp_path, monkeypatch):
    """An engine with a signed log of ten rows, one commit each."""
    monkeypatch.setattr("app.audit.verify.RETRY_SECONDS", 0)  # nobody else writes to it
    if request.param == "sqlite":
        engine = create_engine(f"sqlite:///{tmp_path / 'log.db'}")
        Base.metadata.create_all(engine, tables=[T, User.__table__])
    else:
        engine = request.getfixturevalue("schema")
        Base.metadata.create_all(engine, tables=[T, User.__table__])  # only these: 15 tables per test are slow
    engine = engine.execution_options(audit_digests=DigestFile(tmp_path / "digests" / "log.jsonl", KEY))
    with Session(engine) as db:
        for n in range(1, 11):
            db.add(entry(n))
            db.commit()
    yield engine
    engine.dispose()


def digests(engine):
    return engine.get_execution_options()["audit_digests"]


def check(engine):
    with Session(engine) as db:
        return verify(db)


def rebuild(engine, start=1):
    """What an attacker with full access to the database can do: calculate all hashes again."""
    with engine.begin() as c:
        previous = c.scalar(select(T.c.hash).where(T.c.id == start - 1)) or GENESIS
        for row in c.execute(select(T).where(T.c.id >= start).order_by(T.c.id)).all():
            new = row_hash(previous, row)
            c.execute(T.update().where(T.c.id == row.id).values(prev_hash=previous, hash=new))
            previous = new


def run(engine, *statements):
    with engine.begin() as c:
        for s in statements:
            c.execute(text(s) if isinstance(s, str) else s)


# ---------------------------------------------------------------- tampering
def test_an_untouched_log_is_intact(log):
    r = check(log)
    assert (r.status, r.checked_rows, r.unsigned_rows, r.signatures) == ("intact", 10, 0, 10)


@pytest.mark.parametrize("column, value", [
    ("actor_username", "analyst"), ("action", "AUTH_LOGOUT"), ("resource", "/y"), ("result", "FAILURE"), ("ip_address", "192.0.2.9"),
    ("details", {"n": 99}), ("details", None), ("timestamp", datetime(2020, 1, 1, tzinfo=timezone.utc)), ("hash", "0" * 64)])
def test_an_edited_row_is_found_whatever_was_edited(log, column, value):
    run(log, T.update().where(T.c.id == 4).values(**{column: value}))
    r = check(log)
    assert (r.status, r.break_reason, r.break_row) == ("broken", "content", 4)


def test_an_edited_time_is_found_to_the_microsecond(log):
    with log.connect() as c:
        moment = c.scalar(select(T.c.timestamp).where(T.c.id == 4))
    run(log, T.update().where(T.c.id == 4).values(timestamp=moment + timedelta(microseconds=1)))
    assert check(log).break_row == 4


def test_an_edited_row_with_a_new_hash_is_found(log):
    run(log, T.update().where(T.c.id == 4).values(result="FAILURE"))
    with log.begin() as c:
        row = c.execute(select(T).where(T.c.id == 4)).one()
        c.execute(T.update().where(T.c.id == 4).values(hash=row_hash(row.prev_hash, row)))
    r = check(log)
    assert (r.break_reason, r.break_row) == ("signature", 4)


@pytest.mark.parametrize("row, found_at", [(1, 2), (5, 6)])
def test_a_deleted_row_is_found(log, row, found_at):
    run(log, f"DELETE FROM audit_logs WHERE id = {row}")
    r = check(log)
    assert (r.status, r.break_reason, r.break_row) == ("broken", "link", found_at)


def test_a_deleted_row_is_found_after_closing_the_gap(log):
    run(log, "DELETE FROM audit_logs WHERE id = 5", *(f"UPDATE audit_logs SET id = {i - 1} WHERE id = {i}" for i in range(6, 11)))
    rebuild(log, 5)
    r = check(log)
    assert (r.break_reason, r.break_row) == ("signature", 5)


def test_an_inserted_row_is_found(log):
    run(log, *(f"UPDATE audit_logs SET id = {i + 1} WHERE id = {i}" for i in range(10, 4, -1)))
    with log.begin() as c:
        prev = c.scalar(select(T.c.hash).where(T.c.id == 4))
        c.execute(insert(T).values(id=5, timestamp=datetime.now(timezone.utc), actor_username="x", action="x", resource="x", result="SUCCESS",
                                   ip_address="x", details={}, prev_hash=prev, hash="0" * 64))
    assert (check(log).status, check(log).break_row) == ("broken", 5)
    rebuild(log, 5)
    assert (check(log).break_reason, check(log).break_row) == ("signature", 5)


def _append_forged_row(engine):
    with engine.begin() as c:
        last = c.execute(select(T).order_by(T.c.id.desc()).limit(1)).one()
        values = dict(id=last.id + 1, timestamp=datetime.now(timezone.utc), actor_username="analyst", action="INCIDENT_CLOSED", resource="/x",
                      result="SUCCESS", ip_address="192.0.2.1", details={})
        row = AuditLog(**values)
        c.execute(insert(T).values(**values, prev_hash=last.hash, hash=row_hash(last.hash, row)))


def test_a_forged_row_at_the_end_is_never_covered_by_a_later_signature(log):
    _append_forged_row(log)
    with Session(log) as db:  # normal use goes on
        db.add(entry(12))
        db.commit()
    r = check(log)
    assert (r.status, r.unsigned_rows, r.first_unsigned) == ("unsigned", 1, 11)


def test_two_swapped_rows_are_found(log):
    run(log, "UPDATE audit_logs SET id = 99 WHERE id = 3", "UPDATE audit_logs SET id = 3 WHERE id = 7", "UPDATE audit_logs SET id = 7 WHERE id = 99")
    assert (check(log).status, check(log).break_row) == ("broken", 3)
    rebuild(log)
    assert (check(log).break_reason, check(log).break_row) == ("signature", 3)


@pytest.mark.parametrize("keep", [7, 0])
def test_cutting_off_the_newest_rows_is_found(log, keep):
    run(log, f"DELETE FROM audit_logs WHERE id > {keep}")
    r = check(log)
    assert (r.break_reason, r.break_row) == ("cut_off", keep + 1)
    with Session(log) as db:  # also after new rows took their place
        for n in range(5 if keep else 12):
            db.add(entry(n))
            db.commit()
    r = check(log)
    assert (r.break_reason, r.break_row) == ("signature", keep + 1)


def test_rebuilding_the_whole_chain_is_found(log):
    run(log, "UPDATE audit_logs SET actor_username = 'analyst' WHERE id = 2")
    rebuild(log)
    r = check(log)
    assert (r.status, r.break_reason, r.break_row) == ("broken", "signature", 2)
    # Without the file outside the database, exactly this attack succeeds.
    assert check(log.execution_options(audit_digests=None)).status == "unsigned"


# ---------------------------------------------------------------- the digest file
def test_forged_damaged_and_missing_signatures(log, tmp_path):
    file = digests(log)
    good = file.path.read_bytes()
    run(log, "UPDATE audit_logs SET actor_username = 'analyst' WHERE id = 10")
    rebuild(log)
    with log.connect() as c:
        new = c.scalar(select(T.c.hash).where(T.c.id == 10))
    lines = good.splitlines(keepends=True)
    forger = DigestFile(tmp_path / "forged.jsonl", OTHER_KEY)
    forger.sign(10, 10, new)
    file.path.write_bytes(b"".join(lines[:-1]) + forger.path.read_bytes())
    assert (check(log).status, check(log).break_reason) == ("broken", "digest_file")
    edited = json.loads(lines[-1])
    edited["hash"] = new
    for bad in (json.dumps(edited).encode() + b"\n", b"rubbish\n", b"[]\n", b"{}\n"):
        file.path.write_bytes(b"".join(lines[:-1]) + bad)
        assert check(log).break_reason == "digest_file"
    file.path.unlink()
    assert check(log).status == "unsigned"


def test_the_public_key_alone_can_check_but_not_sign(log):
    own = digests(log)
    auditor = DigestFile(own.path, public_key=own.public_key)
    assert KEY not in own.path.read_text() + own.public_key
    r = check(log.execution_options(audit_digests=auditor))
    assert r.status == "intact" and not auditor.can_sign


def test_a_digest_file_that_cannot_be_written_never_stops_the_action(log, monkeypatch):
    def full(*_a, **_k):
        raise OSError("disk full")
    with monkeypatch.context() as m, Session(log) as db:
        m.setattr(DigestFile, "sign", full)
        db.add(entry(11))
        db.commit()
    r = check(log)
    assert (r.status, r.checked_rows, r.first_unsigned) == ("unsigned", 11, 11)
    with Session(log) as db:
        r = accept(db)
    assert (r.status, r.accepted_rows) == ("intact", 1)


def test_accept_refuses_a_broken_log(log):
    run(log, "UPDATE audit_logs SET result = 'FAILURE' WHERE id = 4")
    before = digests(log).path.read_bytes()
    with Session(log) as db:
        assert accept(db).status == "broken"
    assert digests(log).path.read_bytes() == before


# ---------------------------------------------------------------- writing
def test_rows_are_chained_at_commit_in_order(log):
    with Session(log) as db:
        db.add(entry(1))
        db.flush()
        db.add_all([entry(2, details=None), entry(3, details={"b": (1, 2.5), 7: "\u20ac \U0001f600", "a": {"y": 1, "x": None}},
                                            timestamp=datetime(2026, 5, 1, 12, tzinfo=timezone(timedelta(hours=5, minutes=30))))])
        db.commit()
        rows = db.scalars(select(AuditLog).where(AuditLog.id > 10).order_by(AuditLog.id)).all()
        assert [r.resource for r in rows] == ["/x/1", "/x/2", "/x/3"]
        assert rows[1].prev_hash == rows[0].hash and rows[2].prev_hash == rows[1].hash
        assert record_audit_event(db, "m", "a", "r", "success", "ip", {"password": "x"}).id == 14
    r = check(log)
    assert (r.status, r.checked_rows, r.signatures) == ("intact", 14, 12)  # one signature per commit


def test_rolled_back_rows_leave_nothing_behind(log):
    with Session(log) as db:
        db.add(entry(1))
        db.flush()
        db.rollback()
        db.add(entry(2))
        db.close()
        db.add(entry(3))
        db.commit()
    with log.connect() as c:
        assert c.execute(select(T.c.id, T.c.resource).where(T.c.id > 10)).all() == [(11, "/x/3")]
    assert check(log).status == "intact"


def test_a_commit_that_fails_signs_nothing(log):
    with Session(log) as db:
        db.add_all([entry(1), User(username=None)])  # breaks NOT NULL
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
        db.commit()
    r = check(log)
    assert (r.status, r.checked_rows, r.signatures) == ("intact", 10, 10)


def test_a_writer_that_goes_around_the_chain_is_refused(log):
    values = dict(actor_username="x", action="x", resource="x", result="x", ip_address="x")
    with Session(log) as db, pytest.raises(IntegrityError):
        db.execute(insert(AuditLog).values(id=11, **values))
    with Session(log) as db, pytest.raises(IntegrityError):
        db.bulk_save_objects([AuditLog(id=11, **values)])


# ---------------------------------------------------------------- PostgreSQL only
def _signed(schema, tmp_path):
    return schema.execution_options(audit_digests=DigestFile(tmp_path / "d.jsonl", KEY))


def test_parallel_writers_keep_one_chain(schema, tmp_path):
    engine = _signed(schema, tmp_path)
    upgrade_database(engine)

    def write(n):
        with Session(engine) as db:
            for i in range(10):
                db.add_all([entry(n), entry(i)])
                db.flush()
                db.rollback() if i % 5 == 4 else db.commit()

    def look(_):
        return check(engine).status
    with ThreadPoolExecutor(12) as pool:
        looks = pool.map(look, range(4))
        list(pool.map(write, range(8)))
        assert set(looks) == {"intact"}  # a check during writing raises no false alarm
    r = check(engine)
    assert (r.status, r.checked_rows, r.signatures) == ("intact", 1 + 8 * 8 * 2, 1 + 8 * 8)


def test_the_audit_lock_is_taken_last(schema, tmp_path):
    """Correlation and risk escalation both change an incident and write audit rows. With the audit lock in the middle they
    would block each other. Here every writer changes the same row."""
    engine = _signed(schema, tmp_path)
    upgrade_database(engine)
    with Session(engine) as db:
        db.add(User(username="x", email="0", hashed_password="x", role="analyst"))
        db.commit()

    def change(n):
        with Session(engine) as db:
            for i in range(10):
                user = db.get(User, 1, populate_existing=True)
                if n % 2:
                    db.add(entry(n))
                    db.flush()
                user.email = f"{n} {i}"
                db.flush()
                db.add(entry(n))
                db.commit()
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(change, range(6)))
    assert check(engine).status == "intact"


def test_upgrade_keeps_and_chains_older_rows(schema, tmp_path):
    engine = _signed(schema, tmp_path)
    command.upgrade(_config(engine), "0003")
    with engine.begin() as c:
        for i in (2, 3, 7):  # ids with gaps, as after a rollback
            c.execute(text("INSERT INTO audit_logs (id, timestamp, actor_username, action, resource, result, ip_address, details) "
                           "VALUES (:i, '2026-03-02 09:00:00.123456+05:30', 'm', 'A', '/x', 'SUCCESS', 'ip', :d)"),
                      {"i": i, "d": None if i == 3 else '{"b": 1.50, "a": "\\u20ac"}'})
        before = c.execute(text("SELECT id, timestamp, actor_username, details::text FROM audit_logs ORDER BY id")).all()
    upgrade_database(engine)
    with engine.connect() as c:
        assert c.execute(text("SELECT id, timestamp, actor_username, details::text FROM audit_logs WHERE id < 8 ORDER BY id")).all() == before
    r = check(engine)
    assert (r.status, r.checked_rows, r.older_rows, r.last_row, r.signatures) == ("intact", 4, 3, 8, 1) and r.protected_since
    upgrade_database(engine)  # again: nothing is signed a second time
    assert check(engine).signatures == 1
    run(engine, "UPDATE audit_logs SET actor_username = 'x' WHERE id = 3")
    assert check(engine).break_row == 3
    rebuild(engine)
    assert check(engine).break_reason == "signature"

    command.downgrade(_config(engine), "0003")
    assert "hash" not in {c["name"] for c in inspect(engine).get_columns("audit_logs")}
    run(engine, "INSERT INTO audit_logs (actor_username, action, resource, result, ip_address) VALUES ('m', 'A', '/x', 'SUCCESS', 'ip')")


def test_upgrade_without_a_key_says_that_nothing_is_signed(schema, tmp_path):
    keyless = schema.execution_options(audit_digests=DigestFile(tmp_path / "d.jsonl"))
    upgrade_database(keyless)
    assert check(keyless).status == "unsigned" and not (tmp_path / "d.jsonl").exists()
    engine = _signed(schema, tmp_path)  # the key was created later
    assert check(engine).status == "unsigned"
    with Session(engine) as db:
        assert accept(db).status == "intact"


# ---------------------------------------------------------------- API and command line
def test_the_log_of_the_running_app_is_intact_and_only_managers_may_check():
    """The log that the tests of this run wrote through the app, with its own database settings, key and signature file."""
    client = TestClient(api)
    assert client.get("/api/v1/audit/verify").status_code == 401
    assert client.get("/api/v1/audit/verify", headers=session("analyst")).status_code == 403
    for name in ("manager", "admin"):
        body = client.get("/api/v1/audit/verify", headers=session(name)).json()
        assert body["status"] == "intact", body
        assert body["checked_rows"] > 0 and "unsigned" not in body


def test_the_api_names_the_first_changed_row(schema, tmp_path):
    engine = _signed(schema, tmp_path)
    upgrade_database(engine)
    from app.core.security import get_password_hash

    def db():
        with Session(engine) as s:
            yield s
    with Session(engine) as s:
        s.add(User(username="manager", email="m@example.com", hashed_password=get_password_hash("ManagerPass123!"), role="manager"))
        s.add(AuditLog(actor_username="manager", action="TEST", resource="/", result="SUCCESS", ip_address="127.0.0.1"))
        s.commit()
    api.dependency_overrides[get_db] = db
    try:
        client = TestClient(api)
        headers = session("manager")
        body = client.get("/api/v1/audit/verify", headers=headers).json()
        assert (body["status"], body["checked_rows"], body["public_key"]) == ("intact", 2, digests(engine).public_key)
        run(engine, "UPDATE audit_logs SET actor_username = 'analyst' WHERE id = 2")
        body = client.get("/api/v1/audit/verify", headers=headers).json()
        assert (body["status"], body["break_row"], body["break_reason"]) == ("broken", 2, "content")
    finally:
        del api.dependency_overrides[get_db]


def test_the_key_is_created_once_and_never_printed(tmp_path, capsys):
    env = tmp_path / "backend" / ".env"
    env.parent.mkdir()
    env.write_text("SECRET_KEY=x\nAUDIT_SIGNING_KEY=\n")
    message = audit_log.ensure_key(tmp_path)
    key = audit_log._read(env, "AUDIT_SIGNING_KEY")
    assert len(bytes.fromhex(key)) == 32 and key not in message + capsys.readouterr().out
    DigestFile(tmp_path / "d", key)
    audit_log.ensure_key(tmp_path)
    assert env.read_text() == f"SECRET_KEY=x\nAUDIT_SIGNING_KEY={key}\n"
