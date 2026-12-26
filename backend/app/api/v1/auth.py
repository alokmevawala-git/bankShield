from typing import Optional

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.auth import attempts, sessions, totp
from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.middleware import IPSFirewallCache
from app.core.security import create_access_token, create_mfa_token, read_token, verify_password
from app.models.audit import AuditLog
from app.models.user import User
from app.utils.untrusted import visible
from app.schemas.auth import LoginRequest, MfaCode, MfaRequired, MfaSetup, MfaToken, Token, UserOut

router = APIRouter(prefix="/auth", tags=["Authentication"])

COOKIE = "bankshield_refresh"
# Only these paths need the cookie. Cookies ignore the port, so other programs on this host would get it for the same path.
COOKIE_PATH = f"{settings.API_V1_STR}/auth/session"


def _audit(db: Session, request: Request, username: str, action: str, result: str, **details) -> None:
    db.add(AuditLog(actor_username=visible(username, 50), action=action, resource=request.url.path, result=result,
                    ip_address=IPSFirewallCache.get_client_ip(request), details=details or None))


def _too_many(wait: int, what: str) -> HTTPException:
    # Not in the audit log: every refused guess would write a row, and the failures before it are there.
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, f"Too many wrong {what}. Try again later.", {"Retry-After": str(wait)})


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, {"WWW-Authenticate": "Bearer"})


def _user_of(mfa_token: str, db: Session) -> User:
    """The user whose password was just accepted. Locked, so that one code cannot be used by two requests at once."""
    username = read_token(mfa_token, "mfa")
    user = db.query(User).filter(User.username == username).with_for_update().first() if username else None
    if user is None or not user.is_active:
        raise _unauthorized("The login took too long. Start again.")
    return user


def _session(user: User, refresh_token: str, request: Request, response: Response) -> dict:
    response.set_cookie(COOKIE, refresh_token, path=COOKIE_PATH, httponly=True, samesite="strict", secure=request.url.scheme == "https",
                        max_age=int(sessions.LONGEST.total_seconds()))
    response.headers["Cache-Control"] = "no-store"
    return {"access_token": create_access_token(subject=user.username, role=user.role), "token_type": "bearer",
            "role": user.role, "username": user.username}


@router.post("/login", response_model=MfaRequired)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """
    Step 1: the password. It never opens a session: the answer only allows step 2, for 5 minutes.
    mfa is "code" (POST /auth/mfa/verify) or "setup" (POST /auth/mfa/setup first, at the first login).
    Implements anti-enumeration: returns identical 401 for unknown user or wrong password.
    """
    address = IPSFirewallCache.get_client_ip(request)
    typed = payload.username
    who = (visible(typed, 50).casefold(), address)
    wait = attempts.passwords_per_address.begin(address) or attempts.passwords_per_user.begin(who)
    if wait:
        raise _too_many(wait, "passwords")

    # No user has a name that is too long or holds hidden characters, and PostgreSQL would fail on some of them
    user = db.query(User).filter(User.username == typed).first() if visible(typed, 50) == typed else None
    # Also checked for unknown users, so that the time of the answer does not tell who exists
    valid = verify_password(payload.password, user.hashed_password if user else None)
    if not user or not valid or not user.is_active:
        _audit(db, request, payload.username, "AUTH_LOGIN", "FAILURE", reason="invalid_credentials")
        db.commit()
        raise _unauthorized("Incorrect username or password")

    attempts.passwords_per_user.succeeded(who)
    attempts.passwords_per_address.undo(address)
    # A right password that is never followed by a code may be a stolen one.
    _audit(db, request, user.username, "AUTH_PASSWORD_ACCEPTED", "SUCCESS")
    db.commit()
    return {"mfa": "code" if user.totp_confirmed else "setup", "mfa_token": create_mfa_token(user.username)}


@router.post("/mfa/setup", response_model=MfaSetup)
def set_up_mfa(payload: MfaToken, response: Response, db: Session = Depends(get_db)):
    """First login only: a new secret for the authenticator app. It counts once a code from it was checked.
    Always a new one, so that nobody who started this earlier shares it."""
    user = _user_of(payload.mfa_token, db)
    if user.totp_confirmed:
        raise HTTPException(status.HTTP_409_CONFLICT, "The second factor is already set up. Only an administrator of the server can reset it.")
    secret = totp.new_secret()
    user.totp_secret = totp.encrypt(secret)
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"secret": secret, "uri": totp.uri(secret, user.username)}


@router.post("/mfa/verify", response_model=Token)
def verify_mfa(payload: MfaCode, request: Request, response: Response, db: Session = Depends(get_db)):
    """Step 2: the code. Opens the session."""
    user = _user_of(payload.mfa_token, db)
    if not user.totp_secret:
        raise HTTPException(status.HTTP_409_CONFLICT, "The second factor is not set up yet")
    if wait := attempts.codes.begin(user.id):
        raise _too_many(wait, "codes")
    step = totp.matching_step(totp.decrypt(user.totp_secret), payload.code, user.totp_last_step)
    if step is None:
        _audit(db, request, user.username, "AUTH_LOGIN", "FAILURE", reason="invalid_code")
        db.commit()
        raise _unauthorized("Wrong or already used code")
    attempts.codes.succeeded(user.id)
    if not user.totp_confirmed:
        user.totp_confirmed = True
        _audit(db, request, user.username, "AUTH_MFA_ENROLLED", "SUCCESS")
    user.totp_last_step = step
    refresh_token = sessions.start(user, db)
    _audit(db, request, user.username, "AUTH_LOGIN", "SUCCESS", role=user.role, factors=["password", "totp"])
    db.commit()
    return _session(user, refresh_token, request, response)


@router.post("/session/refresh", response_model=Token)
def refresh_session(request: Request, response: Response, db: Session = Depends(get_db),
                    bankshield_refresh: Optional[str] = Cookie(None)):
    """A new access token. The refresh token in the cookie works once and is replaced."""
    result = sessions.refresh(bankshield_refresh, IPSFirewallCache.get_client_ip(request), db) if bankshield_refresh else sessions.Refreshed(None)
    if result.user is None:
        raise _unauthorized("The session has ended. Log in again.")
    return _session(result.user, result.token, request, response)


@router.post("/session/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: Session = Depends(get_db), bankshield_refresh: Optional[str] = Cookie(None)):
    """Ends the session. An access token that was already handed out still works until it expires, at most 15 minutes."""
    user = sessions.end(bankshield_refresh, db) if bankshield_refresh else None
    if user:
        _audit(db, request, user.username, "AUTH_LOGOUT", "SUCCESS")
        db.commit()
    response.delete_cookie(COOKIE, path=COOKIE_PATH, httponly=True, samesite="strict")


@router.get("/me", response_model=UserOut)
def get_current_user_profile(current_user: User = Depends(get_current_user)):
    """Returns profile information for the authenticated token bearer."""
    return current_user
