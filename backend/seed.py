from app.core.database import engine, SessionLocal
from app.core.migrate import upgrade_database
from app.core.security import get_password_hash
# Import models to ensure registration with Base.metadata
from app.models import (
    User, Account, Transaction, SecurityEvent,
    Detection, RiskScore, Incident, IncidentNote,
    AuditLog, SecurityControl, Vulnerability, BlockedIP
)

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

        # 2. Seed Baseline GRC Controls
        if db.query(SecurityControl).count() == 0:
            print("[*] Seeding baseline GRC compliance controls...")
            controls = [
                SecurityControl(framework="NIST CSF", control_id="PR.AC-1", name="Identity and Credential Management", description="Identities and credentials are authenticated and audited for authorized users and processes."),
                SecurityControl(framework="NIST CSF", control_id="PR.AC-4", name="Access Permissions & Least Privilege", description="Access permissions are managed, enforcing least privilege and separation of duties."),
                SecurityControl(framework="NIST CSF", control_id="DE.AE-1", name="Anomaly and Event Baselining", description="A baseline of network operations and expected data flows for users and systems is established and managed."),
                SecurityControl(framework="NIST CSF", control_id="RS.AN-1", name="Analysis of Security Events", description="Notifications from detection systems are investigated to verify incidents and evaluate impact."),
                SecurityControl(framework="PCI-DSS", control_id="Req-10.2.1", name="Audit Log Implementation", description="Verify all individual user accesses to financial cardholder data and administrative actions are logged."),
                SecurityControl(framework="PCI-DSS", control_id="Req-11.4", name="Intrusion Detection/Prevention", description="Use intrusion-detection and/or intrusion-prevention techniques to detect and alert on unauthorized network traffic."),
            ]
            db.add_all(controls)
            db.commit()
            print("[+] Seeded 6 standard GRC compliance controls.")

    finally:
        db.close()

if __name__ == "__main__":
    init_db()

