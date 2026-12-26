"""Login key and second factor, from the command line of the server.

    python scripts/mfa.py key               create the key that signs logins in backend/.env, or keep the current one
    python scripts/mfa.py reset USERNAME    lost phone: the user sets up a new authenticator app at the next login

Reset only after you are sure who is asking: until the user has set it up again, the password alone is enough to do so.
"""
import argparse
import os
import secrets
import sys

from ingest_token import ROOT, _read, _write

KEY = "SECRET_KEY"


def _app():
    os.chdir(ROOT / "backend")  # the backend reads .env from here
    sys.path.insert(0, str(ROOT / "backend"))


def ensure_key(root=ROOT):
    """Returns the message to show. Replaces the example key: it is public, so anyone could sign a login with it."""
    sys.path.insert(0, str(ROOT / "backend"))
    from app.core.config import is_weak_key
    env = root / "backend" / ".env"
    if not env.exists():
        raise SystemExit("backend/.env is missing. Run the setup script first.")
    if not is_weak_key(_read(env, KEY)):
        return "Login key already set"
    _write(env, KEY, secrets.token_hex(32))
    return "Created the login key in backend/.env. Restart BankShield; everyone must log in again"


def reset(username, db):
    """Returns the message to show."""
    from app.auth import sessions
    from app.models.audit import AuditLog
    from app.models.user import User
    user = db.query(User).filter(User.username == username).with_for_update().first()
    if user is None:
        raise SystemExit(f"No user {username!r}")
    user.totp_secret, user.totp_confirmed, user.totp_last_step = None, False, None
    sessions.end_all(user, db)
    db.add(AuditLog(actor_username="system:command_line", action="AUTH_MFA_RESET", resource=f"users/{user.id}", result="SUCCESS",
                    ip_address="127.0.0.1", details={"username": username}))
    db.commit()
    return f"{username} sets up a new authenticator app at the next login. All sessions were ended"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("key")
    sub.add_parser("reset").add_argument("username")
    args = ap.parse_args()
    _app()
    if args.command == "key":
        print(f"[+] {ensure_key()}")
        return
    from app.core.database import SessionLocal, engine
    from app.core.migrate import require_current
    import app.models  # noqa: F401  registers all tables
    require_current(engine)
    with SessionLocal() as db:
        print(f"[+] {reset(args.username, db)}")


if __name__ == "__main__":
    main()
