from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer, OAuth2PasswordBearer
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.config import settings
from app.core.database import get_db
from app.core.security import is_ingest_token, read_token
from app.models.user import User
from app.services.audit_service import record

oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.API_V1_STR}/auth/login")
ingest_scheme = HTTPBearer(auto_error=False, scheme_name="IngestToken", description="Service token for monitored servers")


def require_ingest_token(cred: Optional[HTTPAuthorizationCredentials] = Depends(ingest_scheme)) -> None:
    """Only monitored servers that hold the service token: to post events and to fetch the block list. User sessions are not accepted."""
    if not cred or not is_ingest_token(cred.credentials):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid ingestion token",
            headers={"WWW-Authenticate": "Bearer"},
        )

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
    username = read_token(token, "access")
    if username is None:
        raise credentials_exception

    user = db.query(User).filter(User.username == username).first()
    if user is None or not user.is_active:
        raise credentials_exception
    return user

def require_roles(allowed_roles: List[str]):
    """Role-based access control dependency factory."""
    def role_checker(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> User:
        if current_user.role not in allowed_roles:
            # Every one is recorded, because the user is known. Requests without a valid login are not: strangers could fill the log.
            record(db, request, current_user.username, "ACCESS_DENIED", "DENIED", method=request.method, role=current_user.role)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation not permitted. Required role: one of {allowed_roles}, current role: {current_user.role}"
            )
        return current_user
    return role_checker

