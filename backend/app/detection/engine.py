import logging
import threading
from sqlalchemy.orm import Session
from typing import List, Optional, Set

from app.core.database import is_database_down
from app.models.telemetry import SecurityEvent
from app.models.detection import Detection
from app.detection.rules.brute_force import evaluate_brute_force
from app.detection.rules.impossible_travel import evaluate_impossible_travel
from app.detection.rules.password_spraying import evaluate_password_spraying
from app.detection.rules.sql_injection import evaluate_sql_injection
from app.detection.rules.privilege_abuse import evaluate_privilege_abuse
from app.detection.rules.transaction_anomaly import evaluate_transaction_anomaly
from app.detection.rules.structuring import evaluate_structuring
from app.detection.rules.insider_bulk_access import evaluate_insider_bulk_access
from app.detection.rules.rule_command_injection import evaluate_command_injection
from app.detection.rules.rule_path_traversal import evaluate_path_traversal
from app.detection.rules.rule_network_recon import evaluate_network_recon

log = logging.getLogger("bankshield.detection")

RULE_EVALUATORS = [
    evaluate_brute_force,
    evaluate_password_spraying,
    evaluate_impossible_travel,
    evaluate_sql_injection,
    evaluate_privilege_abuse,
    evaluate_transaction_anomaly,
    evaluate_structuring,
    evaluate_insider_bulk_access,
    evaluate_command_injection,
    evaluate_path_traversal,
    evaluate_network_recon,
]

ANALYSIS_INCOMPLETE = "ANALYSIS_INCOMPLETE"  # tells the analysts that a rule crashed; not evidence of an attack
CATCH_UP_SECONDS = 5.0


def process_security_event(event_id: int, db: Session, again: bool = False) -> List[Detection]:
    """
    Runs all registered detection heuristics against a stored event.
    Creates detection alerts for any matching rules and invokes risk scoring.

    Never raises: the event is stored, so the sender must not see an error. A rule that crashes does not stop the others;
    the event is marked "failed" and an alert tells the analysts. If the database goes away, the event stays "pending" and
    the backlog finishes it. again: the event was analysed before, so keep what is already there.
    """
    created: List[Detection] = []
    failed: List[str] = []
    try:
        event = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
        if not event:
            return []
        resume = again and event.analysis == "pending"
        known = {d.rule_name: d for d in db.query(Detection).filter(Detection.event_id == event_id)} if again else {}

        for evaluator in RULE_EVALUATORS:
            try:
                detection = _run_rule(evaluator, event, known, db)
                if detection:
                    created.append(detection)
            except Exception as error:
                _failed(evaluator.__name__, event_id, error, failed, db)

        # Entity risk (P5): adds up over time, and decides about tickets for weak signals and about quarantine.
        try:
            from app.risk.engine import assess
            ticket = assess(event, created, db, resume=resume)
            if ticket:
                created.append(ticket)
        except Exception as error:
            _failed("entity_risk", event_id, error, failed, db)

        _finish(event, failed, again, db)
    except Exception as error:
        db.rollback()
        if is_database_down(error):
            log.error("The database went away while event %s was analysed; it will be finished later", event_id)
            backlog.add(event_id)
        else:  # stays "pending", so the next start tries again
            log.exception("The analysis of event %s stopped", event_id)
    return created


def _run_rule(evaluator, event: SecurityEvent, known: dict, db: Session) -> Optional[Detection]:
    from app.services.risk_service import finish_alert
    result = evaluator(event, db)
    if not result:
        return None
    detection = known.get(result["rule_name"])
    if detection is None:
        detection = Detection(
            event_id=event.id,
            rule_name=result["rule_name"],
            description=result["description"],
            severity=result["severity"],
            confidence_score=result["confidence_score"],
            is_resolved=False
        )
        db.add(detection)
        db.commit()
        db.refresh(detection)
    finish_alert(detection, db)
    return detection


def _failed(step: str, event_id: int, error: Exception, failed: List[str], db: Session) -> None:
    db.rollback()
    if is_database_down(error):
        raise error  # the other rules would fail as well
    log.error("%s crashed on event %s", step, event_id, exc_info=error)
    failed.append(step)


def _finish(event: SecurityEvent, failed: List[str], again: bool, db: Session) -> None:
    """Marks the event and reports crashed rules, with at most one open alert per rule: a broken rule fails on many events."""
    alerts = db.query(Detection).filter(Detection.rule_name == ANALYSIS_INCOMPLETE, Detection.is_resolved.is_(False))
    if again and not failed:
        alerts.filter(Detection.event_id == event.id).update({"is_resolved": True})
    for step in failed:
        text = (f"{step} crashed on this event, so it was not completely checked. Look at the event yourself: someone may be "
                "hiding an attack behind the crash. The server log has the error. All such events are checked again at the next start.")
        if not alerts.filter(Detection.description == text).first():
            db.add(Detection(event_id=event.id, rule_name=ANALYSIS_INCOMPLETE, description=text, severity="medium",
                             confidence_score=1.0, is_resolved=False))
    event.analysis = "failed" if failed else "done"
    db.commit()


class Backlog:
    """Stored events whose analysis was cut short. One background thread finishes them, so no request has to wait.

    At the start of the server these are all unfinished events, also those on which a rule crashed: the new version may have
    fixed it. Later only events that a database failure interrupted. Made for one server process per database, like the
    block list: a second one would also pick up events that the first is just analysing.
    """

    def __init__(self):
        self._ids: Set[int] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def add(self, *event_ids: int) -> None:
        with self._lock:
            self._ids.update(event_ids)

    def load(self, db: Session) -> None:
        self.add(*(i for i, in db.query(SecurityEvent.id).filter(SecurityEvent.analysis != "done")))

    def catch_up(self, session_factory) -> int:
        """Oldest first. Returns how many events are still waiting."""
        with self._lock:
            todo = sorted(self._ids)
        for event_id in todo:
            if self._stop.is_set():
                break
            with self._lock:
                self._ids.discard(event_id)
            with session_factory() as db:
                process_security_event(event_id, db, again=True)
            if event_id in self._ids:  # interrupted again: the database is still away
                break
        return len(self._ids)

    def start(self, session_factory) -> None:
        self._stop.clear()

        def run():
            while not self._stop.is_set():
                try:
                    self.catch_up(session_factory)
                except Exception:
                    log.exception("Catching up failed")
                self._stop.wait(CATCH_UP_SECONDS)
        self._thread = threading.Thread(target=run, name="detection-backlog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(10)
        with self._lock:
            self._ids.clear()  # the next start reads them from the database


backlog = Backlog()
