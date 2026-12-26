"""Checks the audit log in the background and remembers the result, so that somebody is told when it was changed.

The console shows managers a warning, and the server log gets one line per change of the result. Made for one server
process, like the block list. Whoever controls the server can stop this too; an outside check is scripts/audit_log.py verify.
"""
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Optional

from app.audit.verify import BROKEN, INTACT, Report, verify
from app.core.config import settings
from app.core.database import is_database_down

log = logging.getLogger("bankshield.audit")
FIRST_SECONDS = 10    # after the start, which does not wait for the check
MAX_SHARE = 0.05      # the check reads the whole log: as it grows, checks become rarer instead of taking more of the time
FAILED, WAITING, OFF = "failed", "waiting", "off"


class AuditMonitor:
    def __init__(self):
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._reset()

    def _reset(self):
        self._status, self._message, self._checked_at, self._broken_at = WAITING, "The audit log has not been checked yet.", None, None

    def state(self) -> dict:
        """broken_at: when a break was first seen. It stays until the server is restarted, even if the log fits again:
        someone may have changed it back."""
        with self._lock:
            return {"status": self._status, "message": self._message, "checked_at": self._checked_at, "broken_at": self._broken_at}

    def note(self, status: str, message: str) -> None:
        with self._lock:
            before, now = self._status, datetime.now(timezone.utc)
            self._status, self._message, self._checked_at = status, message, now
            if status == BROKEN:
                self._broken_at = self._broken_at or now
        if status == before:
            return
        if status in (BROKEN, FAILED):
            log.error("AUDIT LOG %s: %s", status.upper(), message)
        elif status != INTACT:
            log.warning("Audit log %s: %s", status, message)
        elif before not in (WAITING, OFF):
            log.warning("The audit log is intact again; before, it was %s", before)

    def check(self, session_factory) -> None:
        """Never raises. A check that crashes is reported like a break: someone may have caused it."""
        try:
            report = self._verify(session_factory)
            if report.status == BROKEN:  # a false alarm would be costly, so look twice
                report = self._verify(session_factory)
            self.note(report.status, report.message)
        except Exception as error:
            if is_database_down(error):
                log.warning("The audit log could not be checked, the database is not available")  # the last result stays
                return
            log.exception("The check of the audit log crashed")
            self.note(FAILED, "The check of the audit log crashed, so nobody knows whether it was changed. The server log has the error.")

    @staticmethod
    def _verify(session_factory) -> Report:
        with session_factory() as db:
            return verify(db)

    def start(self, session_factory) -> None:
        self._stop.clear()
        self._reset()
        if not settings.AUDIT_CHECK_MINUTES:
            self._status, self._message = OFF, "The automatic check is switched off (AUDIT_CHECK_MINUTES=0)."
            log.warning("AUDIT_CHECK_MINUTES is 0: nobody will be told if the audit log is changed")
            return

        def run():
            pause = FIRST_SECONDS
            while not self._stop.wait(pause):
                started = time.monotonic()
                self.check(session_factory)
                pause = max(settings.AUDIT_CHECK_MINUTES * 60, (time.monotonic() - started) / MAX_SHARE)
        self._thread = threading.Thread(target=run, name="audit-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(10)


monitor = AuditMonitor()
