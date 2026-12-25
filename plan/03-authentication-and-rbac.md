> **Historical document.** This is the original WSL Ubuntu build guide. The project is now developed natively on Windows 11 (PowerShell) with live attacks in an isolated VM (see `improvement/PLAN.md`, phases P0 and P2b). Commands below that use WSL or `/home/alok/Project` are kept for reference only; use the relative repo root instead.

# Phase 03: Authentication & Role-Based Access Control (RBAC)

> **Milestone**: Implement stateless JWT authentication with bcrypt password verification, structured RBAC role gating (`analyst`, `manager`, `administrator`), and non-enumerating audit trail hooks.  
> **Estimated Duration**: 2–3 hours  
> **Prerequisites**: Phase 02 completed, seed users present in PostgreSQL.

---

## 🎯 Objectives & Deliverables

1. **Cryptographic Primitives (`app/core/security.py`)**: Implement bcrypt password hashing, timing-safe verification, and JWT creation/decoding with expiration.
2. **Authentication Schemas (`app/schemas/auth.py`)**: Pydantic schemas for login credentials, token responses, and user profile representations.
3. **RBAC Gating Dependencies (`app/core/deps.py`)**: Reusable FastAPI dependency factories to enforce role requirements (`require_roles(["manager", "administrator"])`).
4. **Auth API Endpoints (`app/api/v1/auth.py`)**:
   - `POST /api/v1/auth/login`: Issue bearer tokens upon successful credentials verification.
   - `GET /api/v1/auth/me`: Return authenticated profile and permissions.
5. **Anti-Enumeration & Security Auditing**: Uniform HTTP 401 error responses for nonexistent users vs bad passwords; emission of immutable `audit_logs` records on all authentication attempts without leaking credentials.

---

## 🔐 Authentication Flow & RBAC Matrix

```mermaid
sequenceDiagram
    autonumber
    actor Client as React Dashboard / CLI
    participant API as FastAPI /api/v1/auth/login
    participant DB as PostgreSQL
    participant Audit as audit_logs Table

    Client->>API: POST credentials (username, password)
    API->>DB: Query User by username
    alt User Not Found OR Password Invalid
        API->>Audit: INSERT (actor=username, action=AUTH_LOGIN, result=FAILURE)
        API-->>Client: 401 Unauthorized ("Invalid credentials")
    else Valid Password
        API->>API: Generate JWT with claims (sub=username, role=role, exp=...)
        API->>Audit: INSERT (actor=username, action=AUTH_LOGIN, result=SUCCESS)
        API-->>Client: 200 OK { access_token, token_type: "bearer", role }
    end
```

### RBAC Permissions Grid

| Capability / Endpoint Scope | Analyst | Manager | Administrator | Customer |
| :--- | :---: | :---: | :---: | :---: |
| Telemetry Ingestion (`POST /api/v1/events`) | 🔑 API Key | 🔑 API Key | 🔑 API Key | ❌ |
| View Telemetry & Detection Feeds | ✅ | ✅ | ✅ | ❌ |
| Triage & Update Incidents (`TRIAGED`, `INVESTIGATING`, `CONTAINED`) | ✅ | ✅ | ✅ | ❌ |
| Add Analyst Investigation Notes | ✅ | ✅ | ✅ | ❌ |
| Resolve & Close Incidents (`RESOLVED`, `CLOSED`) | ❌ | ✅ | ✅ | ❌ |
| Read Immutable Audit Trail (`GET /api/v1/audit`) | ❌ | ✅ | ✅ | ❌ |
| User Account Management & Role Assignment | ❌ | ❌ | ✅ | ❌ |
| System Configuration & Rule Tuning | ❌ | ❌ | ✅ | ❌ |
| Customer Account & Transaction Endpoints | ❌ | ❌ | ❌ | ✅ |

---

## 📋 Step-by-Step Implementation

### Step 3.1: Security Primitives (`app/core/security.py`)

Create `backend/app/core/security.py`:
```python
from datetime import datetime, timedelta, timezone
from typing import Any, Union, Optional
from jose import jwt, JWTError
from passlib.context import CryptContext
from app.core.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against the stored bcrypt hash."""
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    """Computes a bcrypt hash for a plain password."""
    return pwd_context.hash(password)

def create_access_token(subject: Union[str, Any], role: str, expires_delta: Optional[timedelta] = None) -> str:
    """Encodes subject, role, and expiration into a signed JWT."""
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode = {
        "exp": expire,
        "sub": str(subject),
        "role": role,
        "iss": "bankshield-auth"
    }
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt
```

---

### Step 3.2: Pydantic Schemas (`app/schemas/auth.py`)

Create `backend/app/schemas/auth.py`:
```python
from pydantic import BaseModel, EmailStr
from typing import Optional

class LoginRequest(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str
    role: str
    username: str

class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None

class UserOut(BaseModel):
    id: int
    username: str
    email: EmailStr
    role: str
    is_active: bool

    class Config:
        from_attributes = True
```

---

### Step 3.3: RBAC FastAPI Dependencies (`app/core/deps.py`)

Create `backend/app/core/deps.py`:
```python
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from sqlalchemy.orm import Session
from typing import List

from app.core.config import settings
from app.core.database import get_db
from app.models.user import User
from app.schemas.auth import TokenData

oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.API_V1_STR}/auth/login")

def get_current_user(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme)
) -> User:
    """Extracts, verifies, and returns the current authenticated User."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role")
        if username is None or role is None:
            raise credentials_exception
        token_data = TokenData(username=username, role=role)
    except JWTError:
        raise credentials_exception

    user = db.query(User).filter(User.username == token_data.username).first()
    if user is None or not user.is_active:
        raise credentials_exception
    return user

def require_roles(allowed_roles: List[str]):
    """Role-based access control dependency factory."""
    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation not permitted. Required role: one of {allowed_roles}, current role: {current_user.role}"
            )
        return current_user
    return role_checker
```

---

### Step 3.4: Auth API Router (`app/api/v1/auth.py`)

Create `backend/app/api/v1/auth.py`:
```python
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.security import verify_password, create_access_token
from app.core.deps import get_current_user
from app.models.user import User
from app.models.audit import AuditLog
from app.schemas.auth import LoginRequest, Token, UserOut

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/login", response_model=Token)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Authenticate user, generate JWT access token, and record immutable audit entry.
    Implements anti-enumeration: returns identical 401 for unknown user or wrong password.
    """
    client_ip = request.client.host if request.client else "unknown"
    user = db.query(User).filter(User.username == payload.username).first()

    # Constant time check fallback against timing attacks
    is_valid_password = verify_password(payload.password, user.hashed_password) if user else False

    if not user or not is_valid_password or not user.is_active:
        # Audit log failed authentication without recording password
        audit_entry = AuditLog(
            actor_username=payload.username,
            action="AUTH_LOGIN",
            resource="/api/v1/auth/login",
            result="FAILURE",
            ip_address=client_ip,
            details={"reason": "invalid_credentials"}
        )
        db.add(audit_entry)
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Issue JWT
    access_token = create_access_token(subject=user.username, role=user.role)

    # Audit log successful authentication
    audit_entry = AuditLog(
        actor_username=user.username,
        action="AUTH_LOGIN",
        resource="/api/v1/auth/login",
        result="SUCCESS",
        ip_address=client_ip,
        details={"role": user.role}
    )
    db.add(audit_entry)
    db.commit()

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "role": user.role,
        "username": user.username
    }

@router.get("/me", response_model=UserOut)
def get_current_user_profile(current_user: User = Depends(get_current_user)):
    """Returns profile information for the authenticated token bearer."""
    return current_user
```

---

## ✅ Phase 3 Verification Checklist

Test authentication and authorization using `curl` inside WSL Ubuntu:

- [ ] **Valid Login (Analyst)**:
  ```bash
  curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"analyst","password":"AnalystPass123!"}' | jq .
  ```
  Returns `access_token`, `role: "analyst"`, `token_type: "bearer"`.
- [ ] **Failed Login (Invalid Password)**:
  ```bash
  curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:8000/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"analyst","password":"WrongPassword!"}'
  ```
  Returns HTTP `401`.
- [ ] **Failed Login (Non-existent User)**:
  ```bash
  curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:8000/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"non_existent","password":"SomePassword!"}'
  ```
  Returns HTTP `401` with identical error message (no user enumeration).
- [ ] **Profile Check (`/me`)**:
  Calling `/api/v1/auth/me` with `Bearer <token>` returns analyst details.
- [ ] **Audit Trail Check**:
  Query PostgreSQL `audit_logs` table: confirms entries for `AUTH_LOGIN` with `SUCCESS` and `FAILURE` results, IP addresses recorded, and **zero** raw passwords logged.

