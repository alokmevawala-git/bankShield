import logging
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, Integer, String, event, select, text
from sqlalchemy.orm import Session
from sqlalchemy.sql import func

from app.audit.chain import GENESIS, as_utc, plain_json, row_hash
from app.audit.digest import digest_file_of
from app.core.database import Base

log = logging.getLogger("bankshield.audit")


class AuditLog(Base):
    """Add rows with db.add(AuditLog(...)). They are numbered, chained and written when the transaction commits."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)        # position in the chain
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    actor_username = Column(String(50), nullable=False, index=True)
    action = Column(String(100), nullable=False, index=True)  # e.g. AUTH_LOGIN, INCIDENT_STATUS_TRANSITION
    resource = Column(String(255), nullable=False)
    result = Column(String(20), nullable=False)               # SUCCESS, FAILURE, DENIED
    ip_address = Column(String(45), nullable=False)
    details = Column(JSON, nullable=True)                     # sanitized, no credentials
    prev_hash = Column(String(64), nullable=False)            # hash of the row before
    hash = Column(String(64), nullable=False)                 # covers all columns above; without it a row is refused


# ---------------------------------------------------------------- chaining
# These listeners see every session of the application, so no code that writes an audit row can skip them. Rows wait until
# all other changes are written. The lock is therefore always the last one a transaction takes, and is held only briefly:
# two transactions cannot block each other through it, and commit order is chain order.
_LOCK_ID = 0x41554454  # any fixed number, different from the one in correlation/engine.py
_WAITING, _TO_SIGN = "audit_waiting", "audit_to_sign"


@event.listens_for(Session, "before_flush")
def _hold_back(session, *_):
    for row in [r for r in session.new if isinstance(r, AuditLog) and r.hash is None]:
        session.expunge(row)
        session.info.setdefault(_WAITING, []).append(row)


@event.listens_for(Session, "before_commit")
def _chain(session):
    if session.in_nested_transaction():
        return
    session.flush()
    rows = session.info.pop(_WAITING, None)
    if not rows:
        return
    connection = session.connection(bind_arguments={"mapper": AuditLog})
    if connection.dialect.name == "postgresql":
        connection.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": _LOCK_ID})
    head = connection.execute(select(AuditLog.id, AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)).first()
    last, previous = head or (0, GENESIS)
    for number, row in enumerate(rows, last + 1):
        row.id, row.prev_hash = number, previous
        row.timestamp = as_utc(row.timestamp or datetime.now(timezone.utc))
        row.details = plain_json(row.details)
        row.hash = previous = row_hash(previous, row)
    session.add_all(rows)
    session.info[_TO_SIGN] = (digest_file_of(connection), last + 1, last + len(rows), previous)


@event.listens_for(Session, "after_commit")
def _sign(session):
    digests, *signed = session.info.pop(_TO_SIGN, (None,))
    if digests:
        try:
            digests.sign(*signed)
        except OSError:
            # The action is already done and logged. The check reports these rows as unsigned.
            log.exception("Could not sign audit rows %s to %s", *signed[:2])


@event.listens_for(Session, "after_transaction_end")
def _forget(session, transaction):
    if transaction.parent is None:  # after a commit there is nothing left; after a rollback the rows must not return
        session.info.pop(_WAITING, None)
        session.info.pop(_TO_SIGN, None)
