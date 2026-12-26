"""Tables of the correlation engine (P4). See improvement/CORRELATION_DESIGN.md."""
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.sql import func

from app.core.database import Base


class IncidentMember(Base):
    """Which incident a detection belongs to: at most one."""
    __tablename__ = "incident_members"

    detection_id = Column(Integer, ForeignKey("detections.id"), primary_key=True, autoincrement=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    added_at = Column(DateTime(timezone=True), server_default=func.now())


class DetectionEntity(Base):
    """One entity of one detection. Rule, tactic and time are copied here so that finding links needs one index."""
    __tablename__ = "detection_entities"
    __table_args__ = (UniqueConstraint("detection_id", "kind", "value"),
                      Index("ix_detection_entities_lookup", "kind", "value", "event_time"))

    id = Column(Integer, primary_key=True)
    detection_id = Column(Integer, ForeignKey("detections.id"), nullable=False)
    kind = Column(String(20), nullable=False)       # event, session, user, ip, account
    value = Column(String(255), nullable=False)
    strong = Column(Boolean, nullable=False)        # False: sharing it may be a coincidence
    rule_name = Column(String(100), nullable=False)
    tactic = Column(String(40), nullable=True)
    event_time = Column(DateTime(timezone=True), nullable=False)


class DetectionLink(Base):
    """Why two detections are connected. from_id happened first."""
    __tablename__ = "detection_links"
    __table_args__ = (UniqueConstraint("from_id", "to_id"),)

    id = Column(Integer, primary_key=True)
    from_id = Column(Integer, ForeignKey("detections.id"), nullable=False)
    to_id = Column(Integer, ForeignKey("detections.id"), nullable=False, index=True)
    shared = Column(String(100), nullable=False)    # entity kinds, for example "ip,user"
    strong = Column(Boolean, nullable=False)
    plausible = Column(Boolean, nullable=False)     # the tactic order makes sense
    gap_seconds = Column(Float, nullable=False)
