from sqlalchemy import Column, Integer, String, DateTime, JSON
from sqlalchemy.sql import func
from app.core.database import Base

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    actor_username = Column(String(50), nullable=False, index=True)
    action = Column(String(100), nullable=False, index=True)  # e.g. AUTH_LOGIN, INCIDENT_STATUS_TRANSITION
    resource = Column(String(255), nullable=False)
    result = Column(String(20), nullable=False)               # SUCCESS, FAILURE, DENIED
    ip_address = Column(String(45), nullable=False)
    details = Column(JSON, nullable=True)                     # Immutable payload (sanitized)

