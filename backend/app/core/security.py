import secrets
import bcrypt
from datetime import datetime, timedelta, timezone
from typing import Any, Union, Optional
from jose import jwt, JWTError
from app.core.config import settings

_UNKNOWN_USER = bcrypt.hashpw(secrets.token_bytes(16), bcrypt.gensalt()).decode()

def verify_password(plain_password: str, hashed_password: Optional[str]) -> bool:
    """Verifies a plain password against the stored bcrypt hash. Without a hash it takes as long, and is always False."""
    if hashed_password is None:
        verify_password(plain_password, _UNKNOWN_USER)
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False

def get_password_hash(password: str) -> str:
    """Computes a bcrypt hash for a plain password."""
    pwd_bytes = password.encode("utf-8")[:72]
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(pwd_bytes, salt).decode("utf-8")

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
        "typ": "access",
        "iss": "bankshield-auth"
    }
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt

def create_mfa_token(username: str) -> str:
    """Says only that the password was right. It opens nothing but the second step."""
    return jwt.encode({"sub": username, "typ": "mfa", "iss": "bankshield-auth", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
                      settings.SECRET_KEY, algorithm=settings.ALGORITHM)

def read_token(token: str, typ: str) -> Optional[str]:
    """The user name, or None if the token is not valid, expired or made for something else."""
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError:
        return None
    return payload.get("sub") if payload.get("typ") == typ else None


def is_ingest_token(token: str) -> bool:
    """True if token is the configured service token. With no token configured, nothing matches."""
    expected = settings.INGEST_TOKEN
    return bool(expected) and secrets.compare_digest(token.encode(), expected.encode())
