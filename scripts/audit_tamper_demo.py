"""Demo: change one row of an audit log and see the check find it. Then hide the change, and see the signature find it.

    python scripts/audit_tamper_demo.py

Runs the real chaining, signing and checking code on a new SQLite database in a temporary folder that is deleted
afterwards, with a throwaway key. It never opens the BankShield database.
"""
import secrets
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from sqlalchemy import create_engine, select, update  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

import app.models  # noqa: E402,F401
from app.audit.chain import GENESIS, row_hash  # noqa: E402
from app.audit.digest import DigestFile  # noqa: E402
from app.audit.verify import verify  # noqa: E402
from app.models.audit import AuditLog  # noqa: E402

LOG = AuditLog.__table__
ROWS = [("analyst", "AUTH_LOGIN", "FAILURE"), ("analyst", "AUTH_LOGIN", "SUCCESS"), ("analyst", "IPS_IP_UNBLOCKED", "SUCCESS"),
        ("manager", "AUTH_LOGIN", "SUCCESS"), ("manager", "INCIDENT_STATUS_TRANSITION", "SUCCESS")]


def show(engine, title):
    with Session(engine) as db:
        rows, report = db.execute(select(LOG).order_by(LOG.c.id)).all(), verify(db)
    print(f"\n{title}")
    for r in rows:
        print(f"  {'>>' if r.id == report.break_row else '  '} {r.id}  {r.actor_username:8} {r.action:27} {r.result:8} {r.hash[:12]}")
    print(f"  Check: {report.status.upper()}. {report.message}")
    return report


def main():
    with tempfile.TemporaryDirectory() as folder:
        engine = create_engine(f"sqlite:///{Path(folder) / 'demo.sqlite3'}",
                               execution_options={"audit_digests": DigestFile(Path(folder) / "digests.jsonl", secrets.token_hex(32))})
        try:
            LOG.create(engine)
            with Session(engine) as db:
                for actor, action, result in ROWS:
                    db.add(AuditLog(actor_username=actor, action=action, result=result, resource="/demo", ip_address="192.0.2.10"))
                    db.commit()
            untouched = show(engine, "1. The log as BankShield wrote it")

            with engine.begin() as c:
                c.execute(update(LOG).where(LOG.c.id == 3).values(actor_username="manager"))
            edited = show(engine, "2. Someone edits row 3 in the database: it was not the analyst, but the manager")

            with engine.begin() as c:
                previous = GENESIS
                for row in c.execute(select(LOG).order_by(LOG.c.id)).all():
                    new = row_hash(previous, row)
                    c.execute(update(LOG).where(LOG.c.id == row.id).values(prev_hash=previous, hash=new))
                    previous = new
            rebuilt = show(engine, "3. They also calculate every hash again, so the chain fits together")
        finally:
            engine.dispose()
    ok = (untouched.status, edited.break_row, rebuilt.break_row, rebuilt.break_reason) == ("intact", 3, 3, "signature")
    print("\nBoth changes were found at row 3." if ok else "\nThe demo did NOT behave as expected.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
