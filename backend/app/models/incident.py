from sqlalchemy import JSON, Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    detection_id = Column(Integer, ForeignKey("detections.id"), unique=True, nullable=False)  # the alert that opened it
    incident_number = Column(String(30), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(30), default="NEW", index=True)  # NEW, TRIAGED, INVESTIGATING, CONTAINED, RESOLVED, CLOSED, MERGED
    severity = Column(String(20), nullable=False)
    assigned_to = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), server_default=func.now())

    # Correlation (P4). All members are in incident_members.
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    detection_count = Column(Integer, nullable=False, default=1, server_default="1")
    stages = Column(JSON, nullable=True)  # tactic -> {"first": time, "last": time, "count": alerts}
    merged_into_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)

    # What an analyst found out (P7.3): TRUE_POSITIVE, FALSE_POSITIVE, or empty. Earlier verdicts are in the audit log.
    verdict = Column(String(20), nullable=True)
    verdict_at = Column(DateTime(timezone=True), nullable=True)
    verdict_by = Column(String(50), nullable=True)

    detection = relationship("Detection")
    assignee = relationship("User")
    notes = relationship("IncidentNote", back_populates="incident")

class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # empty: written by the system
    note = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    incident = relationship("Incident", back_populates="notes")
    author = relationship("User")

