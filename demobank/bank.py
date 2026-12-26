"""Bank endpoints. INTENTIONALLY VULNERABLE unless DEMOBANK_HARDENED=true.

Each weakness is marked "WEAKNESS <CWE> (<campaign>)" and listed in README.md. Everything else is meant to be correct.
"""
import hashlib
import posixpath
import secrets
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from demobank.models import BankAccount, BankTransaction, BankUser

STATEMENT_DIR = "/srv/statements"  # path inside FILES_DIR

# Limits that apply only when hardened
LOGIN_WINDOW_S = 15 * 60
MAX_FAILS_PER_USER = 5
MAX_FAILS_PER_IP = 20
MAX_TRANSFER = Decimal("10000")
MAX_DAILY_OUT = Decimal("20000")

RESET_TTL_S = 15 * 60

router = APIRouter(prefix="/api/v1")
bearer = HTTPBearer(auto_error=False)


class LoginLimiter:
    """Counts login attempts per key in a sliding window. An attempt is counted before the password check, so
    parallel guesses cannot slip past the limit; a successful login takes its own attempt back."""

    def __init__(self):
        self._hits = defaultdict(list)
        self._lock = threading.Lock()

    def attempt(self, limits):
        """limits: {key: max attempts}. Returns False, and counts nothing, if any key is at its limit."""
        now = time.monotonic()
        with self._lock:
            for key, limit in limits.items():
                self._hits[key] = [t for t in self._hits[key] if now - t < LOGIN_WINDOW_S]
                if len(self._hits[key]) >= limit:
                    return False
            for key in limits:
                self._hits[key].append(now)
            return True

    def success(self, user_key, ip_key):
        with self._lock:
            self._hits.pop(user_key, None)
            if self._hits[ip_key]:  # only this attempt: one known password must not clear an IP's failures
                self._hits[ip_key].pop()


def init_state(app):
    """In-memory state; it is lost on restart, which is fine for a lab target."""
    app.state.sessions = {}  # bearer token -> user id
    app.state.limiter = LoginLimiter()
    app.state.resets = {}  # username -> (token, expiry)
    app.state.outbox = {}  # username -> last reset token "emailed". Never served over HTTP.


def get_db(request: Request):
    with Session(request.app.state.engine) as db:
        yield db


def is_hardened(request: Request):
    return request.app.state.settings.HARDENED


def current_user(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)):
    user_id = request.app.state.sessions.get(cred.credentials) if cred else None
    user = db.get(BankUser, user_id) if user_id else None
    if not user:
        raise HTTPException(401, "Not logged in")
    request.state.event = {"username": user.username, "role": user.role}  # for events.py
    return user


def find_account(db, number, user, check_owner):
    acc = db.scalar(select(BankAccount).where(BankAccount.account_number == number))
    # Same answer for "missing" and "not yours", so account numbers cannot be probed
    if not acc or (check_owner and acc.user_id != user.id and user.role != "admin"):
        raise HTTPException(404, "Account not found")
    return acc


class LoginIn(BaseModel):
    username: str = Field(max_length=50)
    password: str = Field(max_length=72)


class ResetRequestIn(BaseModel):
    username: str = Field(max_length=50)


class ResetConfirmIn(BaseModel):
    username: str = Field(max_length=50)
    token: str = Field(max_length=100)
    new_password: str = Field(min_length=8, max_length=72)


class TransferIn(BaseModel):
    source_account: str = Field(max_length=20)
    destination_account: str = Field(min_length=1, max_length=20)
    amount: Decimal = Field(gt=0, max_digits=12, decimal_places=2)


@router.post("/auth/login", tags=["Auth"])
def login(body: LoginIn, request: Request, db: Session = Depends(get_db), hardened: bool = Depends(is_hardened)):
    request.state.event = {"username": body.username}
    state = request.app.state
    user_key, ip_key = f"user:{body.username}", f"ip:{request.client.host}"
    # WEAKNESS CWE-307 (C1, C3): without hardening, passwords can be guessed without limit
    if hardened and not state.limiter.attempt({user_key: MAX_FAILS_PER_USER, ip_key: MAX_FAILS_PER_IP}):
        raise HTTPException(429, "Too many attempts, try again later")
    user = db.scalar(select(BankUser).where(BankUser.username == body.username))
    password = body.password.encode()[:72]  # bcrypt limit is in bytes
    if not user or not bcrypt.checkpw(password, user.password_hash.encode()):
        raise HTTPException(401, "Wrong username or password")
    if hardened:
        state.limiter.success(user_key, ip_key)
    token = secrets.token_urlsafe(32)
    state.sessions[token] = user.id
    return {"access_token": token, "token_type": "bearer", "role": user.role}


@router.post("/auth/password-reset/request", tags=["Auth"])
def request_reset(body: ResetRequestIn, request: Request, db: Session = Depends(get_db), hardened: bool = Depends(is_hardened)):
    request.state.event = {"username": body.username}
    if db.scalar(select(BankUser.id).where(BankUser.username == body.username)):
        if hardened:
            token = secrets.token_urlsafe(32)
        else:
            # WEAKNESS CWE-340 (C1): the token depends only on the username and today's UTC date
            token = hashlib.md5(f"{body.username}:{datetime.now(timezone.utc):%Y-%m-%d}".encode()).hexdigest()[:8]  # nosec B324
        request.app.state.resets[body.username] = (token, time.monotonic() + RESET_TTL_S)
        request.app.state.outbox[body.username] = token
    return {"message": "If the user exists, a reset token was sent"}


@router.post("/auth/password-reset/confirm", tags=["Auth"])
def confirm_reset(body: ResetConfirmIn, request: Request, db: Session = Depends(get_db)):
    request.state.event = {"username": body.username}
    state = request.app.state
    token, expiry = state.resets.get(body.username, ("", 0))
    if not token or time.monotonic() > expiry or not secrets.compare_digest(token.encode(), body.token.encode()):
        raise HTTPException(400, "Invalid or expired token")
    del state.resets[body.username]
    user = db.scalar(select(BankUser).where(BankUser.username == body.username))
    user.password_hash = bcrypt.hashpw(body.new_password.encode()[:72], bcrypt.gensalt(rounds=6)).decode()
    db.commit()
    state.sessions = {t: uid for t, uid in state.sessions.items() if uid != user.id}
    return {"message": "Password changed"}


@router.get("/accounts", tags=["Accounts"])
def my_accounts(user: BankUser = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(BankAccount).where(BankAccount.user_id == user.id))
    return [{"account_number": a.account_number, "balance": a.balance} for a in rows]


@router.get("/accounts/{number}/balance", tags=["Accounts"])
def balance(number: str, user: BankUser = Depends(current_user), db: Session = Depends(get_db), hardened: bool = Depends(is_hardened)):
    # WEAKNESS CWE-639 (C6): without hardening, any logged-in user can read any account (IDOR)
    acc = find_account(db, number, user, check_owner=hardened)
    owner = db.get(BankUser, acc.user_id)
    return {"account_number": acc.account_number, "owner": owner.full_name, "email": owner.email, "balance": acc.balance}


@router.post("/banking/transfer", tags=["Accounts"])
def transfer(body: TransferIn, request: Request, user: BankUser = Depends(current_user), db: Session = Depends(get_db),
             hardened: bool = Depends(is_hardened)):
    request.state.event["metadata"] = {"amount": float(body.amount), "source_account": body.source_account,
                                       "destination_account": body.destination_account}
    if body.source_account == body.destination_account:
        raise HTTPException(400, "Source and destination are the same")
    # Lock both rows in a fixed order, so parallel transfers can neither overdraw nor deadlock
    locked = db.scalars(select(BankAccount).where(BankAccount.account_number.in_([body.source_account, body.destination_account]))
                        .order_by(BankAccount.id).with_for_update())
    accounts = {a.account_number: a for a in locked}
    source, dest = accounts.get(body.source_account), accounts.get(body.destination_account)
    if not source or source.user_id != user.id:  # checked in both modes: the IDOR is read-only
        raise HTTPException(404, "Account not found")
    now = datetime.now(timezone.utc)
    # WEAKNESS CWE-799 (C1, C4): without hardening there is no per-transfer or daily limit
    if hardened:
        sent = -Decimal(db.scalar(select(func.coalesce(func.sum(BankTransaction.amount), 0)).where(
            BankTransaction.account_id == source.id, BankTransaction.amount < 0,
            BankTransaction.created_at > now - timedelta(days=1))))
        if body.amount > MAX_TRANSFER or sent + body.amount > MAX_DAILY_OUT:
            raise HTTPException(403, "Transfer limit exceeded")
    if source.balance < body.amount:
        raise HTTPException(400, "Insufficient funds")
    source.balance -= body.amount
    db.add(BankTransaction(account_id=source.id, counterparty=body.destination_account, amount=-body.amount,
                           description="Transfer out", created_at=now))
    if dest:  # an unknown destination counts as an account at another bank
        dest.balance += body.amount
        db.add(BankTransaction(account_id=dest.id, counterparty=body.source_account, amount=body.amount,
                               description="Transfer in", created_at=now))
    db.commit()
    return {"status": "completed", "amount": body.amount, "internal": dest is not None, "balance": source.balance}


@router.get("/statements/search", tags=["Statements"])
def search_statements(q: str = "", user: BankUser = Depends(current_user), db: Session = Depends(get_db),
                      hardened: bool = Depends(is_hardened)):
    if hardened:
        t = BankTransaction
        rows = db.execute(select(t.id, t.created_at, t.counterparty, t.amount, t.description)
                          .join(BankAccount, BankAccount.id == t.account_id)
                          .where(BankAccount.user_id == user.id, t.description.contains(q, autoescape=True))).mappings()
        return [dict(r) for r in rows]
    # WEAKNESS CWE-89 (C2): the search text is pasted into the SQL statement
    sql = ("SELECT id, created_at, counterparty, amount, description FROM bank_transactions "
           f"WHERE account_id IN (SELECT id FROM bank_accounts WHERE user_id = {user.id}) AND description LIKE '%{q}%'")  # nosec B608
    try:
        # no_parameters: send the text as it is, otherwise the driver reads "%" as a placeholder
        rows = db.connection().exec_driver_sql(sql, execution_options={"no_parameters": True}).mappings()
        return [dict(r) for r in rows]
    except SQLAlchemyError:
        raise HTTPException(500, "Database error")


@router.get("/statements/download", tags=["Statements"], response_class=PlainTextResponse)
def download_statement(file: str, request: Request, user: BankUser = Depends(current_user), db: Session = Depends(get_db),
                       hardened: bool = Depends(is_hardened)):
    if hardened:
        find_account(db, file.removesuffix(".csv"), user, check_owner=True)  # so the name is a known account number
        file = file.removesuffix(".csv") + ".csv"
    # WEAKNESS CWE-22 (C2): without hardening, "../" and absolute paths leave the statements folder.
    # Safety net, not a fix: FILES_DIR acts as the root of the file system, so only planted fake files can leak.
    root = request.app.state.settings.FILES_DIR.resolve()
    virtual = posixpath.normpath(posixpath.join(STATEMENT_DIR, file)).lstrip("/")
    try:
        path = (root / virtual).resolve()
        if path.is_relative_to(root) and path.is_file():
            return path.read_text(encoding="utf-8")
    except (OSError, ValueError):  # names the operating system does not accept
        pass
    raise HTTPException(404, "File not found")


@router.get("/admin/users", tags=["Admin"])
def list_users(user: BankUser = Depends(current_user), db: Session = Depends(get_db)):
    if user.role != "admin":  # checked in both modes: C1 probes this and must be refused
        raise HTTPException(403, "Admins only")
    return [{"id": u.id, "username": u.username, "full_name": u.full_name, "email": u.email, "role": u.role}
            for u in db.scalars(select(BankUser).order_by(BankUser.id))]
