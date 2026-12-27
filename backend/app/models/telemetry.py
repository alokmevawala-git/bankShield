from sqlalchemy import Column, Index, Integer, String, DateTime, JSON, text
from sqlalchemy.sql import func
from app.core.database import Base

class SecurityEvent(Base):
    __tablename__ = "security_events"
    # Finds the few events that still need work without reading the whole table.
    __table_args__ = (Index("ix_security_events_unfinished", "id", postgresql_where=text("analysis <> 'done'"),
                            sqlite_where=text("analysis <> 'done'")),
                      Index("ix_security_events_user_time", text("lower(username)"), "timestamp"))

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    source = Column(String(50), nullable=False)            # web, api, auth_service
    event_type = Column(String(50), nullable=False, index=True) # login_failed, sql_syntax_anomaly, etc.
    username = Column(String(50), index=True, nullable=True)
    source_ip = Column(String(45), index=True, nullable=False)
    resource = Column(String(255), nullable=False)
    severity = Column(String(20), default="info")          # info, low, medium, high, critical
    metadata_json = Column("metadata", JSON, nullable=True)
    # pending: stored, not (completely) checked yet. failed: a rule crashed on it. done: every rule has seen it.
    analysis = Column(String(10), nullable=False, default="pending", server_default="done")

