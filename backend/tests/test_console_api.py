"""What the analyst console reads and writes (P7): verdicts, live figures and lab results."""
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1 import lab_results
from app.models.audit import AuditLog
from app.models.detection import Detection
from app.models.incident import Incident
from app.models.telemetry import SecurityEvent
from tests.conftest import session
from tests.test_audit_coverage import API, client, make_db  # noqa: F401  fixtures

REAL, FALSE = "TRUE_POSITIVE", "FALSE_POSITIVE"


def judge(client, verdict, incident=1, role="analyst"):  # noqa: F811
    return client.post(f"{API}/incidents/{incident}/verdict", json={"verdict": verdict}, headers=session(role))


def add_incident(db, i, **columns):
    db.add(Detection(id=i, event_id=1, rule_name="SQL_INJECTION_INDICATOR", severity="high", confidence_score=0.9, description="d"))
    db.flush()
    db.add(Incident(id=i, detection_id=i, incident_number=f"INC-{i}", title="t", severity="HIGH", **{"status": "TRIAGED", **columns}))


# ---- verdicts
def test_a_verdict_is_stored_with_its_record_and_takes_the_incident_on(client, make_db):  # noqa: F811
    assert judge(client, REAL).json()["current_status"] == "TRIAGED"
    shown = client.get(f"{API}/incidents", headers=session("analyst")).json()[0]
    assert (shown["verdict"], shown["verdict_by"], shown["status"]) == (REAL, "analyst", "TRIAGED") and shown["verdict_at"]
    with make_db() as db:
        rows = db.query(AuditLog).order_by(AuditLog.id).all()
        assert [r.action for r in rows] == ["INCIDENT_STATUS_TRANSITION", "INCIDENT_VERDICT"]
        assert rows[1].details == {"from": None, "to": REAL, "incident_number": "INC-1"}


def test_a_verdict_can_be_changed_and_taken_back(client, make_db):  # noqa: F811
    for verdict in (REAL, FALSE, None):
        assert judge(client, verdict, role="manager").status_code == 200
    with make_db() as db:
        i = db.get(Incident, 1)
        assert (i.verdict, i.verdict_at, i.verdict_by) == (None, None, None)
        steps = [(r.details["from"], r.details["to"]) for r in db.query(AuditLog).filter_by(action="INCIDENT_VERDICT").order_by(AuditLog.id)]
        assert steps == [(None, REAL), (REAL, FALSE), (FALSE, None)]


def test_the_same_verdict_twice_is_recorded_once(client, make_db):  # noqa: F811
    judge(client, REAL), judge(client, REAL)
    with make_db() as db:
        assert db.query(AuditLog).filter_by(action="INCIDENT_VERDICT").count() == 1


def test_a_verdict_on_a_merged_or_missing_incident_is_refused(client, make_db):  # noqa: F811
    with make_db() as db:
        add_incident(db, 2, status="MERGED", merged_into_id=1)
        db.commit()
    assert judge(client, REAL, incident=2).status_code == 409 and judge(client, REAL, incident=9).status_code == 404
    assert judge(client, "MAYBE").status_code == 422
    with make_db() as db:
        assert db.query(AuditLog).count() == 0 and db.get(Incident, 2).verdict is None


# ---- live figures
@pytest.mark.parametrize("window, steps", [("1h", 60), ("24h", 48), ("7d", 56)])
def test_live_figures(client, make_db, window, steps):  # noqa: F811
    now = datetime.now(timezone.utc)
    with make_db() as db:
        db.get(SecurityEvent, 1).timestamp = now - timedelta(seconds=1)
        db.add(SecurityEvent(id=2, source="web", event_type="x", source_ip="192.0.2.1", resource="/", timestamp=now - timedelta(minutes=20)))
        db.add(SecurityEvent(id=3, source="web", event_type="x", source_ip="192.0.2.1", resource="/", timestamp=now - timedelta(days=30)))
        db.add(SecurityEvent(id=4, source="web", event_type="x", source_ip="192.0.2.1", resource="/", timestamp=now + timedelta(days=30)))
        add_incident(db, 2, verdict=REAL, verdict_at=now - timedelta(days=30))
        add_incident(db, 3, verdict=REAL, verdict_at=now - timedelta(minutes=20))
        add_incident(db, 4, verdict=FALSE, verdict_at=now - timedelta(seconds=1), status="CLOSED")
        db.commit()
    data = client.get(f"{API}/metrics/live?window={window}", headers=session("analyst")).json()
    s = data["series"]
    assert len(s) == steps and [p["time"] for p in s] == sorted(p["time"] for p in s)
    assert sum(p["events"] for p in s) == 2 and sum(p["alerts"] for p in s) == 4  # four alerts of event 1
    assert s[0]["precision"] == 1 and s[-1]["precision"] == pytest.approx(2 / 3)
    assert data["verdicts"] == {"true_positives": 2, "false_positives": 1}
    assert (data["open_incidents"], data["unjudged_incidents"], data["ticket_limit"], data["riskiest"]) == (3, 1, 70, [])


def test_without_verdicts_there_is_no_precision(client):  # noqa: F811
    s = client.get(f"{API}/metrics/live", headers=session("analyst")).json()["series"]
    assert {p["precision"] for p in s} == {None}
    assert client.get(f"{API}/metrics/live?window=1y", headers=session("analyst")).status_code == 422


# ---- lab results
def test_every_listed_lab_result_can_be_read(client):  # noqa: F811
    listed = client.get(f"{API}/lab-results", headers=session("analyst")).json()
    assert [r["id"] for r in listed] == list(lab_results.REPORTS)
    for r in listed:
        body = client.get(f"{API}/lab-results/{r['id']}", headers=session("analyst")).json()
        assert body["markdown"].startswith("# ") and len(body["charts"]) == len(lab_results.REPORTS[r["id"]].charts)


@pytest.mark.parametrize("name", ["risk_tuning", "..%2F..%2FREADME", "../../backend/.env", "%2e%2e%2fPROGRESS"])
def test_no_other_file_can_be_read(client, name):  # noqa: F811
    assert client.get(f"{API}/lab-results/{name}", headers=session("analyst")).status_code == 404


def test_the_console_works_without_the_lab_folder(client, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(lab_results, "FOLDER", tmp_path)
    assert client.get(f"{API}/lab-results", headers=session("analyst")).json() == []


@pytest.mark.parametrize("path", ["/metrics/live", "/lab-results", "/lab-results/risk"])
def test_customers_and_strangers_see_nothing(client, make_db, path):  # noqa: F811
    from app.models.user import User
    with make_db() as db:
        db.add(User(username="guest", email="g@example.com", hashed_password="x", role="customer"))
        db.commit()
    assert client.get(API + path, headers=session("guest")).status_code == 403
    assert client.get(API + path).status_code in (401, 403)
