# 04 - Authentication & Role-Based Access Control (RBAC)

## Authentication Architecture

BankShield implements a stateless, token-based authentication mechanism using **JSON Web Tokens (JWT)** and cryptographic password hashing with **bcrypt**.

```mermaid
sequenceDiagram
    autonumber
    actor User as Analyst / Manager / Admin
    participant Client as React Dashboard
    participant API as FastAPI Backend
    participant DB as PostgreSQL

    User->>Client: Enters credentials (username, password)
    Client->>API: POST /api/v1/auth/login (OAuth2 Password Request)
    API->>DB: Fetch user by username
    DB-->>API: User record (including hashed_password)
    API->>API: Verify password using passlib (bcrypt)
    alt Invalid Password
        API-->>Client: 401 Unauthorized + write AUDIT_LOG (FAILURE)
    else Valid Password
        API->>API: Generate JWT (sub=username, role=user.role, exp=...)
        API->>DB: Write AUDIT_LOG (LOGIN_SUCCESS)
        API-->>Client: 200 OK { access_token, token_type: "bearer" }
    end
    Client->>API: GET /api/v1/incidents (Authorization: Bearer <token>)
    API->>API: Decode JWT & Validate signature + role
    API-->>Client: Return authorized payload
```

---

## Role Definitions & Permissions Matrix

The system specifies three internal operational roles:

| Action / Capability | Analyst | Manager | Administrator |
| :--- | :---: | :---: | :---: |
| View Security Events & Telemetry | ✅ | ✅ | ✅ |
| View Detections & Risk Scores | ✅ | ✅ | ✅ |
| View Incidents | ✅ | ✅ | ✅ |
| Update Incident Status (`TRIAGED`, `INVESTIGATING`, `CONTAINED`) | ✅ | ✅ | ✅ |
| Add Analyst Notes to Incidents | ✅ | ✅ | ✅ |
| Approve Incident Resolution / Close Incidents (`RESOLVED`, `CLOSED`) | ❌ | ✅ | ✅ |
| Generate SOC & Compliance Reports | ❌ | ✅ | ✅ |
| Manage User Accounts & Assign Roles | ❌ | ❌ | ✅ |
| Configure Detection Engine Rules & System Settings | ❌ | ❌ | ✅ |
| View the Audit Log and Check It for Changes | ❌ | ✅ | ✅ |

---

## Implementation Details

### 1. Password Hashing
Password hashing is handled via `passlib[bcrypt]`:
```python
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)
```

### 2. JWT Generation & Validation
Tokens are signed with a symmetric secret key using `HS256`:
```python
from datetime import datetime, timedelta, timezone
from jose import JWTError, jwt

SECRET_KEY = "CHANGE_IN_PRODUCTION_ENV"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
```

### 3. Role-Based FastAPI Dependencies
Route access is enforced using FastAPI's dependency injection system:

```python
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

def require_role(allowed_roles: list[str]):
    def role_checker(current_user = Depends(get_current_user)):
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation"
            )
        return current_user
    return role_checker
```

### Example Route Enforcement
```python
# Analysts, Managers, and Admins can view incidents
@router.get("/incidents")
def list_incidents(user = Depends(require_role(["analyst", "manager", "administrator"]))):
    ...

# Only Managers and Admins can close incidents
@router.post("/incidents/{id}/close")
def close_incident(id: str, user = Depends(require_role(["manager", "administrator"]))):
    ...

# Only Administrators can manage user roles
@router.post("/admin/users/{id}/role")
def change_user_role(id: str, role: str, user = Depends(require_role(["administrator"]))):
    ...
```

---

## Security Best Practices
1. **Never commit secrets**: Store `SECRET_KEY`, `POSTGRES_PASSWORD`, etc., in `.env`.
2. **Explicit error messages**: Authentication failures should return generic `Incorrect username or password` to prevent username enumeration attacks.
3. **Audit every auth event**: Every login failure, token issuance, and permission denial triggers an entry in `audit_logs`.

