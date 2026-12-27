"""Risk per entity (P5). See improvement/RISK_DESIGN.md."""
from sqlalchemy import JSON, Column, DateTime, Float, ForeignKey, Index, Integer, String, UniqueConstraint

from app.core.database import Base


class EntityRisk(Base):
    """The current risk of one user, address or account. Points are as of `as_of` and fade from then on."""
    __tablename__ = "entity_risk"
    __table_args__ = (UniqueConstraint("kind", "value"),)

    id = Column(Integer, primary_key=True)
    kind = Column(String(20), nullable=False)       # user, ip, account, host
    value = Column(String(255), nullable=False)
    as_of = Column(DateTime(timezone=True), nullable=True)
    sources = Column(JSON, nullable=False)          # rule -> {"tactic", "points", "count"}
    chain = Column(Float, nullable=False)
    alert_events = Column(Integer, nullable=False)
    score = Column(Float, nullable=False)
    level = Column(String(20), nullable=False)
    rank = Column(Float, nullable=False, index=True)  # orders entities by today's score without fading every row
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True)  # the latest incident of this entity


class RiskContribution(Base):
    """Why an entity has its score: one row for each event that added to it."""
    __tablename__ = "risk_contributions"
    __table_args__ = (UniqueConstraint("event_id", "kind", "value"), Index("ix_risk_contributions_entity", "kind", "value", "event_time"))

    id = Column(Integer, primary_key=True)
    event_id = Column(Integer, ForeignKey("security_events.id"), nullable=False)
    detection_id = Column(Integer, ForeignKey("detections.id"), nullable=True)  # empty for a weak signal
    kind = Column(String(20), nullable=False)
    value = Column(String(255), nullable=False)
    rule_name = Column(String(100), nullable=False)
    tactic = Column(String(40), nullable=True)
    points = Column(Float, nullable=False)
    chain_tactics = Column(Integer, nullable=False)
    score_after = Column(Float, nullable=False)
    event_time = Column(DateTime(timezone=True), nullable=False)
