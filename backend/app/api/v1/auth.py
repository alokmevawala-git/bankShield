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

    # Verify password if user exists
    is_valid_password = verify_password(payload.password, user.hashed_password) if user else False

    if not user or not is_valid_password or not user.is_active:
        # Audit log failed authentication without recording plain password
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

