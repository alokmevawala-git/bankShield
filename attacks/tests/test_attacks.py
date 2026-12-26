"""Attack campaigns run against a real in-process demo bank (no ports, no BankShield). Verifies the attacker's
effects on the bank and that ground truth is recorded. Live detection is checked in test_detection_e2e.py."""
import random

import httpx
import pytest
from starlette.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from attacks import campaigns
from attacks.client import AttackClient, UnsafeTarget, assert_safe_target
from attacks.run import run
from demobank.config import Settings
from demobank.main import create_app
from demobank.seed import seed, write_files

SRC = ["198.51.100.11", "198.51.100.12", "198.51.100.13"]


class Recorder(list):
    put = list.append

    def stats(self):
        return {}


@pytest.fixture
def bank(tmp_path):
    def _make(hardened=False):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        seed(engine)
        write_files(engine, tmp_path / "files")
        app = create_app(Settings(_env_file=None, HARDENED=hardened, FILES_DIR=tmp_path / "files"), engine)
        app.state.sender = Recorder()
        return app
    return _make


def client_for(app, source_ips=SRC):
    factory = lambda base, ip: TestClient(app, base_url=base, client=(ip or "198.51.100.9", 40000))  # noqa: E731
    return AttackClient("http://127.0.0.1:8100", source_ips, client_factory=factory)


def steps(client, campaign):
    return [a["step"] for a in client.actions if a["campaign"] == campaign]


# -- safety guard --

def test_safe_target_guard(bank):
    app = bank()
    good = client_for(app)
    assert good.preflight()["service"] == "demobank"
    good.close()
    for base in ("http://8.8.8.8:8100", "https://real-bank.example.com", "ftp://127.0.0.1"):
        with pytest.raises(UnsafeTarget):
            assert_safe_target(base, lambda p: (200, {"service": "demobank", "warning": "vulnerable"}))
    with pytest.raises(UnsafeTarget):  # right host, wrong service
        assert_safe_target("http://127.0.0.1:8100", lambda p: (200, {"service": "something-else"}))
    with pytest.raises(UnsafeTarget):  # health unreachable
        def boom(p):
            raise httpx.ConnectError("refused")
        assert_safe_target("http://127.0.0.1:8100", boom)


# -- campaigns --

def test_c1_takes_over_and_drains(bank):
    app = bank()
    with client_for(app) as c:
        campaigns.run_c1(c, random.Random(1))
    a = c.actions
    logins = [x for x in a if x["step"] == "credential_stuffing"]
    assert len(logins) == 8 and all(x["status"] == 401 for x in logins)
    assert [x["status"] for x in a if x["step"] == "successful_login"] == [200]
    assert [x["status"] for x in a if x["step"] == "privilege_abuse"] == [403]  # customer cannot reach admin
    transfer = [x for x in a if x["step"] == "large_transfer"]
    assert transfer and transfer[0]["status"] == 200  # account drained in vulnerable mode
    assert all(x["malicious"] for x in a)


def test_c2_sqli_and_traversal_land(bank):
    app = bank()  # vulnerable
    with client_for(app) as c:
        campaigns.run_c2(c, random.Random(1))
    sqli = [x for x in c.actions if x["step"] == "sqli"]
    assert len(sqli) == len(campaigns.SQLI_PAYLOADS) and sqli[0]["status"] == 200
    traversal = [x for x in c.actions if x["step"] == "path_traversal"]
    assert any(x["status"] == 200 for x in traversal)  # fake files leak when vulnerable
    cmd = [x for x in c.actions if x["step"] == "command_injection"]
    assert cmd and all(x["status"] == 404 and x["note"] for x in cmd)  # no endpoint: attempt only


def test_c2_hardened_blocks_the_same_attacks(bank):
    app = bank(hardened=True)
    with client_for(app) as c:
        campaigns.run_c2(c, random.Random(1))
    assert all(x["status"] in (200, 404) for x in c.actions if x["step"] == "sqli")  # no 500, no dump
    assert all(x["status"] == 404 for x in c.actions if x["step"] == "path_traversal")


def test_c3_sprays_many_users_across_source_ips(bank):
    app = bank()
    with client_for(app) as c:
        campaigns.run_c3(c, random.Random(1))
    spray = [x for x in c.actions if x["step"] == "spray"]
    assert len({x["username"] for x in spray}) == 40 and len({x["source_ip"] for x in spray}) == len(SRC)
    assert any(x["status"] == 200 for x in spray)  # a few common passwords match
    assert [x["status"] for x in c.actions if x["step"] == "spray_success"] == [200]


def test_c4_structures_under_the_limit(bank):
    app = bank()
    with client_for(app) as c:
        campaigns.run_c4(c, random.Random(1))
    transfers = [x for x in c.actions if x["step"] == "structured_transfers"]
    assert transfers and all(x["status"] == 200 for x in transfers)


def test_c5_two_locations_then_transfer(bank):
    app = bank()
    with client_for(app) as c:
        campaigns.run_c5(c, random.Random(1))
    home = [x for x in c.actions if x["step"] == "home_login"]
    remote = [x for x in c.actions if x["step"] == "remote_login"]
    assert home[0]["status"] == 200 and remote[0]["status"] == 200
    assert home[0]["source_ip"] != remote[0]["source_ip"]  # the "impossible" part


def test_c6_insider_reads_in_bulk(bank):
    app = bank()
    with client_for(app) as c:
        campaigns.run_c6(c, random.Random(1))
    reads = [x for x in c.actions if x["step"] == "bulk_access"]
    assert len(reads) == 30 and all(x["status"] == 200 for x in reads)  # admin can read any account
    assert [x["status"] for x in c.actions if x["step"] == "export"] == [200]


# -- runner output --

def test_run_writes_ground_truth(bank, tmp_path):
    app = bank()
    import json
    out_dir, summary = run("http://127.0.0.1:8100", ["C1", "C2"], client=client_for(app), out_root=tmp_path)
    rows = [json.loads(l) for l in (out_dir / "labels.jsonl").read_text().splitlines()]
    assert rows and all({"campaign", "step", "tactic", "technique", "malicious", "source_ip"} <= set(r) for r in rows)
    assert summary["held_out_included"] == ["C2"] and summary["total_requests"] == len(rows)
    assert set(json.loads((out_dir / "summary.json").read_text())["by_step"])  # non-empty
    assert (out_dir / "manifest.json").exists()


def test_run_refuses_an_unsafe_target():
    with pytest.raises(UnsafeTarget):
        run("http://8.8.8.8", ["C1"], source_ips=[None])
