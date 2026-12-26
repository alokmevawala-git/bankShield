from sqlalchemy import BigInteger, Column, ForeignKey, Integer, String, Boolean, DateTime, false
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
    # Second factor (app/auth/totp.py). The secret is encrypted, and counts only after a first code was checked.
    totp_secret = Column(String(255), nullable=True)
    totp_confirmed = Column(Boolean, nullable=False, default=False, server_default=false())
    totp_last_step = Column(BigInteger, nullable=True)  # time step of the last code, which cannot be used again


class RefreshToken(Base):
    """One per refresh; all tokens of one login share a family (app/auth/sessions.py)."""
    __tablename__ = "refresh_tokens"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    family = Column(String(32), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, unique=True)
    created_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    session_ends_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    revoked = Column(Boolean, nullable=False, default=False)

