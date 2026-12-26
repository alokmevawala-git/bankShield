"""The tamper-evident audit log, from the command line.

    python scripts/audit_log.py key       create the signing key in backend/.env, or keep the current one
    python scripts/audit_log.py verify    check the log; exit code 0 only if it is intact
    python scripts/audit_log.py accept    sign the rows that have no signature, as they are now. Look at them first.

An auditor can check with the public key alone, on another machine too:
    python scripts/audit_log.py verify --public-key HEX --digests copy-of-the-file.jsonl
The private key is never printed. Keep a copy of the digest file on another machine: whoever has both the database and
this server can change the log unnoticed.
"""
import argparse
import os
import secrets
import sys

from ingest_token import ROOT, _read, _write

KEY = "AUDIT_SIGNING_KEY"


def ensure_key(root=ROOT):
    """Returns the message to show. There is no --rotate: signatures of the old key would no longer be valid."""
    env = root / "backend" / ".env"
    if not env.exists():
        raise SystemExit("backend/.env is missing. Run the setup script first.")
    if _read(env, KEY):
        return "Audit signing key already set"
    _write(env, KEY, secrets.token_hex(32))
    return "Created the audit signing key in backend/.env"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["key", "verify", "accept"])
    ap.add_argument("--public-key", default="", help="check the signatures with this key instead of the one in backend/.env")
    ap.add_argument("--digests", help="another digest file")
    args = ap.parse_args()
    if args.command == "key":
        print(f"[+] {ensure_key()}")
        return 0

    digests = os.path.abspath(args.digests) if args.digests else None
    os.chdir(ROOT / "backend")  # the backend reads .env from here
    sys.path.insert(0, str(ROOT / "backend"))
    from sqlalchemy.orm import Session

    from app.audit.digest import DigestFile, digest_file_of
    from app.audit.verify import BROKEN, INTACT, accept, verify
    from app.core.database import engine
    from app.core.migrate import require_current
    require_current(engine)
    if args.command == "verify" and (args.public_key or digests):
        own = digest_file_of(engine)
        checked = engine.execution_options(audit_digests=DigestFile(digests or own.path, public_key=args.public_key or own.public_key or ""))
    else:
        checked = engine
    with Session(checked) as db:
        report = (accept if args.command == "accept" else verify)(db)
    print(f"[{'+' if report.status == INTACT else '!'}] {report.status.upper()}: {report.message}")
    if report.status == BROKEN:
        print(f"    rows checked before the break: {report.checked_rows}")
    else:
        print(f"    rows {report.checked_rows}, signatures {report.signatures}, accepted by hand {report.accepted_rows}, "
              f"chained since {report.protected_since}, older rows {report.older_rows}")
    print(f"    public key {digest_file_of(checked).public_key}")
    return 0 if report.status == INTACT else 1


if __name__ == "__main__":
    sys.exit(main())
