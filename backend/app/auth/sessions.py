"""Sessions with rotating refresh tokens (RFC 9700, section 4.14).

An access token lives 15 minutes and cannot be taken back. The refresh token gets the next one, works only once and is
replaced each time. If a used one comes back, two parties have it: thief and owner cannot be told apart, so the whole session ends.
One exception: a page that is reloaded during a refresh never gets the new token. So the old one works again for 30 seconds,
as long as nobody used its replacement. That replacement becomes invalid, so if both parties go on, the session still ends.
Only hashes are stored.
"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import NamedTuple, Optional

from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.user import RefreshToken, User

IDLE = timedelta(minutes=60)      # without any request
LONGEST = timedelta(hours=8)      # one shift; then log in again
LOST_ANSWER = timedelta(seconds=30)


class Refreshed(NamedTuple):
    user: Optional[User]  # None: refused
    token: str = ""


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _utc(moment: datetime) -> datetime:
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment


def _issue(user_id: int, family: str, ends_at: datetime, now: datetime, db: Session) -> str:
    token = secrets.token_urlsafe(32)
    db.add(RefreshToken(user_id=user_id, family=family, token_hash=_hash(token), created_at=now,
                        expires_at=min(now + IDLE, ends_at), session_ends_at=ends_at))
    return token


def start(user: User, db: Session) -> str:
    """The caller commits."""
    now = datetime.now(timezone.utc)
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id, RefreshToken.session_ends_at < now).delete()
    return _issue(user.id, secrets.token_hex(16), now + LONGEST, now, db)


def _find(token: str, db: Session) -> Optional[RefreshToken]:
    """Locks the user, so that everything that happens to the sessions of one user happens one after the other."""
    row = db.query(RefreshToken).filter(RefreshToken.token_hash == _hash(token)).first()
    if row is not None:
        db.query(User).filter(User.id == row.user_id).with_for_update().populate_existing().one()
        db.refresh(row)
    return row


def _end(row: RefreshToken, db: Session) -> None:
    db.query(RefreshToken).filter(RefreshToken.family == row.family).update({"revoked": True})


def refresh(token: str, address: str, db: Session) -> Refreshed:
    now = datetime.now(timezone.utc)
    row = _find(token, db)
    if row is None:
        return Refreshed(None)
    user = db.get(User, row.user_id)
    family = db.query(RefreshToken).filter(RefreshToken.family == row.family)
    if row.revoked and family.filter(RefreshToken.revoked.is_(False)).first() is None:
        return Refreshed(None)  # ended before
    replaced = family.filter(RefreshToken.id > row.id)
    lost_answer = (row.used_at is not None and not row.revoked and now - _utc(row.used_at) <= LOST_ANSWER
                   and replaced.filter(RefreshToken.used_at.isnot(None)).first() is None)
    if row.revoked or (row.used_at is not None and not lost_answer):
        _end(row, db)
        db.add(AuditLog(actor_username=user.username, action="AUTH_REFRESH_REUSED", resource="/api/v1/auth/session/refresh", result="DENIED",
                        ip_address=address, details={"reason": "a used token came back; the session was ended"}))
        db.commit()
        return Refreshed(None)
    if _utc(row.expires_at) <= now or not user.is_active:
        return Refreshed(None)
    if lost_answer:
        replaced.update({"revoked": True})
    else:
        row.used_at = now
    new = _issue(user.id, row.family, _utc(row.session_ends_at), now, db)
    db.commit()
    return Refreshed(user, new)


def end(token: str, db: Session) -> Optional[User]:
    """Logout. The caller commits. Returns whose session it was."""
    row = _find(token, db)
    if row is None or row.revoked:
        return None
    _end(row, db)
    return db.get(User, row.user_id)


def end_all(user: User, db: Session) -> None:
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id).update({"revoked": True})
