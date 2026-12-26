from app.core.database import engine, SessionLocal
from app.core.migrate import upgrade_database
from app.core.security import get_password_hash
# Import models to ensure registration with Base.metadata
from app.models import (
    User, Account, Transaction, SecurityEvent,
    Detection, RiskScore, Incident, IncidentNote,
    AuditLog, SecurityControl, Vulnerability, BlockedIP
)

from app.services.grc_catalog import CATALOG

def init_db():
    print("[*] Creating or upgrading the database tables in PostgreSQL...")
    upgrade_database(engine)
    print("[+] The database schema is up to date.")

    db = SessionLocal()
    try:
        # 1. Seed System Users
        if db.query(User).count() == 0:
            print("[*] Seeding default users...")
            users = [
                User(username="admin", email="admin@bankshield.local", hashed_password=get_password_hash("AdminPass123!"), role="administrator"),
                User(username="manager", email="manager@bankshield.local", hashed_password=get_password_hash("ManagerPass123!"), role="manager"),
                User(username="analyst", email="analyst@bankshield.local", hashed_password=get_password_hash("AnalystPass123!"), role="analyst"),
                User(username="demo_user", email="demo@bankshield.local", hashed_password=get_password_hash("UserPass123!"), role="customer"),
            ]
            db.add_all(users)
            db.commit()

            # Seed demo account
            demo_user = db.query(User).filter(User.username == "demo_user").first()
            account = Account(
                user_id=demo_user.id,
                account_number="ACCT-9874561230",
                balance=15420.50,
                account_type="checking",
                status="active"
            )
            db.add(account)
            db.commit()
            print("[+] Seeded default users (admin, manager, analyst, demo_user) and demo account.")

        # 2. GRC controls: reference data from the catalogue, so an older list is replaced
        wanted = {(c.framework, c.control_id): (c.name, f"{c.status}: {c.mechanism} {c.gap}".strip()) for c in CATALOG}
        stored = {(c.framework, c.control_id): (c.name, c.description) for c in db.query(SecurityControl)}
        if stored != wanted:
            db.query(SecurityControl).delete()
            db.add_all(SecurityControl(framework=f, control_id=i, name=n, description=d) for (f, i), (n, d) in wanted.items())
            db.commit()
            print(f"[+] Stored {len(wanted)} GRC controls.")

    finally:
        db.close()

if __name__ == "__main__":
    init_db()

