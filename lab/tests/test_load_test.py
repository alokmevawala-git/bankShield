import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import load_test as lt  # noqa: E402

BINARIES = str(lt.WINDOWS_PG) if lt.WINDOWS_PG.exists() else None


def test_percentile_is_the_nearest_rank():
    values = list(range(1, 101))
    assert [lt.percentile(values, p) for p in (0.5, 0.95, 0.99, 1)] == [50, 95, 99, 100]
    assert lt.percentile([7], 0.95) == 7


def test_workload_is_in_time_order_and_reproducible():
    mixed, ordinary = lt.workload(lt.MIXED, 400), lt.workload(lt.ORDINARY, 400)
    assert len(mixed) == len(ordinary) == 400 and mixed != ordinary and mixed == lt.workload(lt.MIXED, 400)
    times = [json.loads(b)["timestamp"] for b in mixed]
    assert times == sorted(times)
    assert "lab_id" not in json.loads(mixed[0])  # the label must not reach BankShield


def test_report_shows_median_range_and_a_broken_audit_log():
    row = {"requests": 1, "seconds": 1, "p50": 1, "p95": 2, "p99": 3, "max": 4, "alerts": 5, "audit_rows": 6}
    rows = [{"kind": lt.MIXED, "check": "off", "senders": 1, "repeat": i, **row, "per_second": v} for i, v in enumerate((50, 70, 90))]
    data = {"date": "d", "events": 1500, "repeats": 3, "machine": {"system": "s", "processors": 1, "processor": "p", "python": "3"}, "rows": rows,
            "light": [{"request": "no login (401)", "check": "off", "repeat": 0, **row, "per_second": 9}], "growth": [{"stored_before": 0, "per_second": 60, "p95": 2}], "audit_intact_after_growth": False}
    text = "\n".join(lt.report(data))
    assert "70 (50 to 90)" in text and "NOT INTACT" in text


@pytest.mark.skipif(not BINARIES and not (shutil.which("initdb") and shutil.which("pg_ctl")), reason="needs the PostgreSQL programs")
def test_a_copied_database_works_and_its_audit_log_is_intact(tmp_path):
    bodies = lt.workload(lt.MIXED, 15)
    with lt.Postgres(tmp_path, BINARIES) as pg:
        for name, check, listed in (("first", True, 300), ("copy", False, 300)):
            with lt.Server(pg, tmp_path, name, check, listed) as s:
                lt.send(s.port, 2, lt.ingest(s.token, bodies), 201)
                assert pg.sql("SELECT count(*) FROM security_events", name)[0][0] == 15
                # The listed address is refused only while the check is installed
                lt.send(s.port, 1, [("GET", "/api/v1/events", None, {"X-Forwarded-For": lt.BLOCKED})] * 2, 403 if check else 401)
                assert s.audit()
        with pytest.raises(RuntimeError, match="0 of 1"), lt.Server(pg, tmp_path, "refused") as s:
            lt.send(s.port, 1, lt.ingest("wrong", bodies[:1]), 201)
