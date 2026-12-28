# 04 - Authentication & Role-Based Access Control (RBAC)

## Login

Every account needs two things to log in: its password and a six-digit code from an authenticator app. There is no switch to turn the code off.

```mermaid
sequenceDiagram
    autonumber
    actor User as Analyst / Manager / Admin
    participant Client as React console
    participant API as FastAPI backend

    User->>Client: username and password
    Client->>API: POST /auth/login
    API-->>Client: mfa = "setup" or "code", and a 5-minute token that only allows the next step
    opt First login
        Client->>API: POST /auth/mfa/setup
        API-->>Client: new secret key, typed into the app by the user
    end
    User->>Client: six-digit code
    Client->>API: POST /auth/mfa/verify
    API-->>Client: access token (15 minutes) and refresh token (cookie)
    loop When the access token has expired
        Client->>API: POST /auth/session/refresh
        API-->>Client: new access token and new refresh token
    end
    Client->>API: POST /auth/session/logout
```

| Part | How it works | Code |
| :--- | :--- | :--- |
| Password | bcrypt. Unknown users take as long as known ones and get the same answer | `app/core/security.py` |
| Code | TOTP (RFC 6238): SHA-1, 6 digits, 30 seconds, one step of clock difference allowed. A code works once. Tested with the values of the RFC | `app/auth/totp.py` |
| Secret of the app | Encrypted in the database with a key made from `SECRET_KEY`, shown once, as a QR code and as text. The QR code is drawn in the browser, so no other server sees the key | `app/auth/totp.py` |
| Access token | JWT, 15 minutes, kept only in the memory of the page. Role and "active" are read from the database for every request | `app/core/deps.py` |
| Refresh token | Random, only its hash is stored. In a cookie that scripts cannot read and other sites cannot send. A session ends after 60 minutes without a refresh, and always after 8 hours | `app/auth/sessions.py` |
| Rotation | A refresh token works once. If a used one comes back, someone copied it, so the whole session ends (audit: `AUTH_REFRESH_REUSED`) | `app/auth/sessions.py` |
| Guessing | 5 wrong passwords per user and address, 30 per address, 5 wrong codes per user, each in 5 minutes. Then 429 | `app/auth/attempts.py` |

**One exception to rotation.** A page that is reloaded during a refresh never receives the new token. The old one therefore works again for 30 seconds, as long as nobody used its replacement, and the replacement becomes invalid. Without this, a quick reload logged the user out and was recorded as a theft (seen in the browser).

**Lost phone:** `python scripts/mfa.py reset USERNAME` on the server. All sessions of the user end and the next login sets up a new app. The reset is in the audit log.

### Limits

- **The first login is trusted.** Until a user has set up the app, the password alone is enough to do it. Someone who knows the password could be first. The demo passwords are public, so set up every account before others can reach the server.
- A code can be passed on by a fake login page within its 30 seconds. Only hardware keys or passkeys prevent that.
- `SECRET_KEY` signs logins and protects the app secrets. Who can read `backend/.env` can log in as anyone; the simulations use that on purpose (`scripts/console_session.py`). After changing the key, reset every user with `scripts/mfa.py`. The server does not start with the old public example key.
- Logout ends the session, but an access token that was already handed out works until it expires, at most 15 minutes.
- Attempts are counted in memory, for one server process. A restart clears them.
- Someone at the same address as an analyst (a shared office address) can block that analyst's login for 5 minutes.

---

## Role Definitions & Permissions Matrix

The system specifies three internal operational roles. Three rows are planned only: BankShield has no page or endpoint to make reports, to manage users or to change rules. Users come from `backend/seed.py`, and the rules are code.

| Action / Capability | Analyst | Manager | Administrator |
| :--- | :---: | :---: | :---: |
| View Security Events & Telemetry | ✅ | ✅ | ✅ |
| View Detections & Risk Scores | ✅ | ✅ | ✅ |
| View Incidents | ✅ | ✅ | ✅ |
| Update Incident Status (`TRIAGED`, `INVESTIGATING`, `CONTAINED`) | ✅ | ✅ | ✅ |
| Add Analyst Notes to Incidents | ✅ | ✅ | ✅ |
| Approve Incident Resolution / Close Incidents (`RESOLVED`, `CLOSED`) | ❌ | ✅ | ✅ |
| Generate SOC & Compliance Reports (planned) | ❌ | ✅ | ✅ |
| Manage User Accounts & Assign Roles (planned) | ❌ | ❌ | ✅ |
| Configure Detection Engine Rules & System Settings (planned) | ❌ | ❌ | ✅ |
| View the Audit Log and Check It for Changes | ❌ | ✅ | ✅ |

---

## Implementation Details

### Role-Based FastAPI Dependencies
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

The idea, not the exact code. Incidents are closed with `PATCH /incidents/{id}/status`, and there is no route for user roles.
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
3. **Audit every auth event**: Accepted passwords, wrong passwords and codes, logins, logouts, enrolments, resets and reused refresh tokens are in `audit_logs`. Refused attempts (429) are not, or an attacker could fill the log.

