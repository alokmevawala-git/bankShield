> **Historical document.** This is the original WSL Ubuntu build guide. The project is now developed natively on Windows 11 (PowerShell) with live attacks in an isolated VM (see `improvement/PLAN.md`, phases P0 and P2b). Commands below that use WSL or `/home/alok/Project` are kept for reference only; use the relative repo root instead.

# Phase 02: Database Schema & FastAPI Core Foundation

> **Milestone**: Build the foundational data layer with SQLAlchemy 2.x for all 10 core tables, configure FastAPI application lifecycle, and seed baseline users, accounts, and GRC controls.  
> **Estimated Duration**: 2–3 hours  
> **Prerequisites**: Phase 01 completed, PostgreSQL running, `.venv` activated.

---

## 🎯 Objectives & Deliverables

1. **Environment Configuration**: Implement `app/core/config.py` with `pydantic-settings` reading from `.env`.
2. **Database Engine & Session Management**: Configure connection pooling, SQLAlchemy 2.0 DeclarativeBase, and `get_db` dependency in `app/core/database.py`.
3. **The 10 Core Relational Models**: Define complete SQLAlchemy ORM models across banking, security telemetry, detections, incidents, and audit domains.
4. **Database Seeder**: Create `backend/seed.py` to populate initial administrative and SOC accounts, demo customer accounts, and GRC control mappings.
5. **FastAPI Application Scaffold**: Build `app/main.py` with CORS, structured JSON error handling, and `/health` database check.
6. **Verification Milestone**: Confirm all 10 tables exist in PostgreSQL, seed data verifies, and `/health` returns HTTP 200.

---

## 📊 Database Architecture (10 Core Tables)

```mermaid
erDiagram
    USERS ||--o{ ACCOUNTS : owns
    ACCOUNTS ||--o{ TRANSACTIONS : initiates
    USERS ||--o{ AUDIT_LOGS : performs
    USERS ||--o{ INCIDENT_NOTES : authors
    SECURITY_EVENTS ||--o{ DETECTIONS : triggers
    DETECTIONS ||--o{ INCIDENTS : escalates_to
    DETECTIONS ||--|| RISK_SCORES : scored_by
    INCIDENTS ||--o{ INCIDENT_NOTES : contains
    CONTROLS ||--o{ DETECTIONS : aligns_with
```

### Table Definitions Summary:
1. `users`: System actors (`analyst`, `manager`, `administrator`, `customer`), password hashes, activation state.
2. `accounts`: Simulated banking accounts (`account_number`, `balance`, `checking`/`savings`, `active`/`frozen`).
3. `transactions`: Financial movements (`amount`, `transfer`/`withdrawal`/`deposit`, `status`, `timestamp`).
4. `security_events`: Normalized raw security telemetry (`timestamp`, `source`, `event_type`, `username`, `source_ip`, `resource`, `severity`, `metadata` JSONB).
5. `detections`: Heuristic detection alerts (`rule_name`, `description`, `severity`, `confidence_score`, `is_resolved`).
6. `risk_scores`: Explainable 4-factor risk decomposition (`base_severity`, `confidence`, `asset_criticality`, `actor_privilege`, `composite_score`).
7. `incidents`: Formal response tickets (`incident_number`, `title`, `status`, `severity`, `assigned_to`, timestamps).
8. `incident_notes`: Analyst investigation notes and audit remarks.
9. `audit_logs`: Immutable chronological log of sensitive actions (`actor_username`, `action`, `resource`, `result`, `ip_address`, `details`).
10. `controls` & `vulnerabilities`: NIST/PCI-DSS regulatory mappings and tracked CVE weaknesses.

---

## 📋 Step-by-Step Implementation

### Step 2.1: Configuration Module (`app/core/config.py`)

Create `backend/app/core/config.py`:
```python
from pydantic_settings import BaseSettings
from typing import List

class Settings(BaseSettings):
    PROJECT_NAME: str = "BankShield Security Platform"
    API_V1_STR: str = "/api/v1"
    SECRET_KEY: str = "supersecret_bankshield_dev_key_replace_in_production_1234567890"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 8  # 8 hours for SOC analyst shifts
    
    # Database Settings
    POSTGRES_SERVER: str = "localhost"
    POSTGRES_USER: str = "bankshield_user"
    POSTGRES_PASSWORD: str = "BankShieldSecurePass123!"
    POSTGRES_DB: str = "bankshield"
    POSTGRES_PORT: str = "5432"
    
    # CORS Origins (Allow React Vite dev server on Windows localhost)
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://localhost:8000"
    ]

    @property
    def SQLALCHEMY_DATABASE_URI(self) -> str:
        return f"postgresql://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"

    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
```

Create `backend/.env`:
```ini
PROJECT_NAME="BankShield Security Platform"
SECRET_KEY="supersecret_bankshield_dev_key_replace_in_production_1234567890"
POSTGRES_SERVER="localhost"
POSTGRES_USER="bankshield_user"
POSTGRES_PASSWORD="BankShieldSecurePass123!"
POSTGRES_DB="bankshield"
POSTGRES_PORT="5432"
```

---

### Step 2.2: Database Engine & Session (`app/core/database.py`)

Create `backend/app/core/database.py`:
```python
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from app.core.config import settings

engine = create_engine(
    settings.SQLALCHEMY_DATABASE_URI,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
```

---

### Step 2.3: Data Models Specification (`app/models/`)

Implement the SQLAlchemy models across domain-specific files:

#### 1. `app/models/user.py`
```python
from sqlalchemy import Column, Integer, String, Boolean, DateTime
from sqlalchemy.sql import func
from app.core.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="analyst")  # analyst, manager, administrator, customer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
```

#### 2. `app/models/banking.py`
```python
from sqlalchemy import Column, Integer, String, Numeric, DateTime, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base

class Account(Base):
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    account_number = Column(String(32), unique=True, index=True, nullable=False)
    balance = Column(Numeric(15, 2), default=0.00, nullable=False)
    account_type = Column(String(20), default="checking")  # checking, savings
    status = Column(String(20), default="active")          # active, frozen, closed
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User")

class Transaction(Base):
    __tablename__ = "transactions"

    id = Column(Integer, primary_key=True, index=True)
    source_account_id = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    destination_account_id = Column(String(32), nullable=False)
    amount = Column(Numeric(15, 2), nullable=False)
    transaction_type = Column(String(20), nullable=False)  # transfer, withdrawal, deposit
    status = Column(String(20), default="completed")       # completed, flagged, rejected
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    source_account = relationship("Account")
```

#### 3. `app/models/telemetry.py`
```python
from sqlalchemy import Column, Integer, String, DateTime, JSON
from sqlalchemy.sql import func
from app.core.database import Base

class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    source = Column(String(50), nullable=False)            # web, api, auth_service
    event_type = Column(String(50), nullable=False, index=True) # login_failed, sql_syntax_anomaly, etc.
    username = Column(String(50), index=True, nullable=True)
    source_ip = Column(String(45), index=True, nullable=False)
    resource = Column(String(255), nullable=False)
    severity = Column(String(20), default="info")          # info, low, medium, high, critical
    metadata_json = Column("metadata", JSON, nullable=True)
```

#### 4. `app/models/detection.py`
```python
from sqlalchemy import Column, Integer, String, Text, Float, Boolean, DateTime, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base

class Detection(Base):
    __tablename__ = "detections"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id"), nullable=True)
    rule_name = Column(String(100), nullable=False, index=True)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False)          # low, medium, high, critical
    confidence_score = Column(Float, nullable=False)       # 0.0 to 1.0
    is_resolved = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    event = relationship("SecurityEvent")
    risk_score = relationship("RiskScore", back_populates="detection", uselist=False)

class RiskScore(Base):
    __tablename__ = "risk_scores"

    id = Column(Integer, primary_key=True, index=True)
    detection_id = Column(Integer, ForeignKey("detections.id"), unique=True, nullable=False)
    base_severity_weight = Column(Float, nullable=False)   # 0 to 40
    confidence_factor = Column(Float, nullable=False)      # 0 to 25
    asset_criticality = Column(Float, nullable=False)      # 0 to 20
    actor_privilege = Column(Float, nullable=False)        # 0 to 15
    composite_score = Column(Float, nullable=False, index=True) # 0 to 100
    severity_label = Column(String(20), nullable=False)    # LOW, MEDIUM, HIGH, CRITICAL
    calculated_at = Column(DateTime(timezone=True), server_default=func.now())

    detection = relationship("Detection", back_populates="risk_score")
```

#### 5. `app/models/incident.py`
```python
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    detection_id = Column(Integer, ForeignKey("detections.id"), unique=True, nullable=False)
    incident_number = Column(String(30), unique=True, index=True, nullable=False) # e.g. INC-202610-001
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(30), default="NEW", index=True) # NEW, TRIAGED, INVESTIGATING, CONTAINED, RESOLVED, CLOSED
    severity = Column(String(20), nullable=False)
    assigned_to = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), server_default=func.now())

    detection = relationship("Detection")
    assignee = relationship("User")
    notes = relationship("IncidentNote", back_populates="incident")

class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    note = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    incident = relationship("Incident", back_populates="notes")
    author = relationship("User")
```

#### 6. `app/models/audit.py`
```python
from sqlalchemy import Column, Integer, String, DateTime, JSON
from sqlalchemy.sql import func
from app.core.database import Base

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    actor_username = Column(String(50), nullable=False, index=True)
    action = Column(String(100), nullable=False, index=True) # e.g. AUTH_LOGIN, INCIDENT_TRANSITION
    resource = Column(String(255), nullable=False)
    result = Column(String(20), nullable=False)              # SUCCESS, FAILURE, DENIED
    ip_address = Column(String(45), nullable=False)
    details = Column(JSON, nullable=True)                    # Immutable parameters (NO PASSWORDS)
```

#### 7. `app/models/grc.py`
```python
from sqlalchemy import Column, Integer, String, Text, DateTime
from sqlalchemy.sql import func
from app.core.database import Base

class SecurityControl(Base):
    __tablename__ = "controls"

    id = Column(Integer, primary_key=True, index=True)
    framework = Column(String(50), nullable=False, index=True) # NIST CSF, PCI-DSS, CIS Controls
    control_id = Column(String(30), nullable=False, index=True) # e.g. DE.AE-1, PCI 10.2.1
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(50), unique=True, index=True, nullable=True) # e.g. CVE-2024-XXXX
    title = Column(String(200), nullable=False)
    severity = Column(String(20), nullable=False)                       # Low, Medium, High, Critical
    status = Column(String(30), default="IDENTIFIED")                   # IDENTIFIED, REMEDIATING, MITIGATED
    created_at = Column(DateTime(timezone=True), server_default=func.now())
```

---

### Step 2.4: Database Seeder Script (`backend/seed.py`)

Create `backend/seed.py` to create tables and populate baseline users, demo accounts, and standard GRC controls:
```python
from app.core.database import engine, Base, SessionLocal
from app.core.security import get_password_hash
from app.models.user import User
from app.models.banking import Account
from app.models.grc import SecurityControl

def init_db():
    print("[*] Creating all database tables in PostgreSQL...")
    Base.metadata.create_all(bind=engine)
    print("[+] All 10 tables created successfully.")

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
            account = Account(user_id=demo_user.id, account_number="ACCT-9874561230", balance=15420.50, account_type="checking", status="active")
            db.add(account)
            db.commit()
            print("[+] Seeded 4 default users and demo customer account.")

        # 2. Seed Baseline GRC Controls
        if db.query(SecurityControl).count() == 0:
            print("[*] Seeding GRC framework controls...")
            controls = [
                SecurityControl(framework="NIST CSF", control_id="PR.AC-1", name="Identity and Credential Management", description="Identities and credentials are authenticated and audited for authorized users and processes."),
                SecurityControl(framework="NIST CSF", control_id="DE.AE-1", name="Anomaly and Event Baselining", description="A baseline of network operations and expected data flows for users and systems is established and managed."),
                SecurityControl(framework="NIST CSF", control_id="RS.AN-1", name="Analysis of Security Events", description="Notifications from detection systems are investigated to verify incidents and evaluate impact."),
                SecurityControl(framework="PCI-DSS", control_id="Req-10.2.1", name="Audit Log Implementation", description="Verify all individual user accesses to financial cardholder data and administrative actions are logged."),
                SecurityControl(framework="PCI-DSS", control_id="Req-11.4", name="Intrusion Detection/Prevention", description="Use intrusion-detection and/or intrusion-prevention techniques to detect and alert on unauthorized network traffic."),
            ]
            db.add_all(controls)
            db.commit()
            print("[+] Seeded 5 standard GRC compliance controls.")

    finally:
        db.close()

if __name__ == "__main__":
    init_db()
```

---

### Step 2.5: FastAPI Main Application (`app/main.py`)

Create `backend/app/main.py`:
```python
from fastapi import FastAPI, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.core.config import settings
from app.core.database import get_db

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url=f"{settings.API_V1_STR}/docs",
    redoc_url=f"{settings.API_V1_STR}/redoc"
)

# Set all CORS enabled origins
if settings.BACKEND_CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.BACKEND_CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

@app.get("/health", status_code=status.HTTP_200_OK, tags=["Health"])
def health_check(db: Session = Depends(get_db)):
    """Verifies that the API service and PostgreSQL database are healthy."""
    db.execute(text("SELECT 1"))
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "database": "connected"
    }
```

---

## ✅ Phase 2 Verification Checklist

Run inside WSL Ubuntu (`/home/alok/Project/backend` with `.venv` active):

- [ ] Execute `python seed.py` — outputs table creation and seeder success messages.
- [ ] Connect with `psql` and run `\dt` — confirms all 10 tables exist:
  `users`, `accounts`, `transactions`, `security_events`, `detections`, `risk_scores`, `incidents`, `incident_notes`, `audit_logs`, `controls`, `vulnerabilities`.
- [ ] Check seeded rows: `SELECT username, role FROM users;` returns `admin`, `manager`, `analyst`, `demo_user`.
- [ ] Run FastAPI dev server: `uvicorn app.main:app --reload --host 0.0.0.0 --port 8000`.
- [ ] Test health check from WSL: `curl -s http://127.0.0.1:8000/health | jq .` returns:
  `{"status": "healthy", "service": "BankShield Security Platform", "database": "connected"}`.
- [ ] Open in Windows Host browser: `http://localhost:8000/api/v1/docs` displays the interactive Swagger documentation.

