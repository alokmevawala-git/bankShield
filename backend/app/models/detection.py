from sqlalchemy import Column, Integer, String, Text, Float, Boolean, DateTime, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base
from app.detection.attack_tags import ATTACK_TAGS

class Detection(Base):
    __tablename__ = "detections"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id"), nullable=True)
    rule_name = Column(String(100), nullable=False, index=True)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False)          # low, medium, high, critical
    confidence_score = Column(Float, nullable=False)       # 0.0 to 1.0
    is_resolved = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    event = relationship("SecurityEvent")
    risk_score = relationship("RiskScore", back_populates="detection", uselist=False)

    @property
    def tactic(self):
        """ATT&CK tactic of the rule, or None for a rule without a tag."""
        tag = ATTACK_TAGS.get(self.rule_name)
        return tag.tactic if tag else None

    @property
    def technique(self):
        tag = ATTACK_TAGS.get(self.rule_name)
        return tag.technique if tag else None

class RiskScore(Base):
    __tablename__ = "risk_scores"

    id = Column(Integer, primary_key=True, index=True)
    detection_id = Column(Integer, ForeignKey("detections.id"), unique=True, nullable=False)
    base_severity_weight = Column(Float, nullable=False)   # 0 to 40
    confidence_factor = Column(Float, nullable=False)      # 0 to 25
    asset_criticality = Column(Float, nullable=False)      # 0 to 20
    actor_privilege = Column(Float, nullable=False)        # 0 to 15
    composite_score = Column(Float, nullable=False, index=True) # 0 to 100
    severity_label = Column(String(20), nullable=False)    # LOW, MEDIUM, HIGH, CRITICAL
    calculated_at = Column(DateTime(timezone=True), server_default=func.now())

    detection = relationship("Detection", back_populates="risk_score")

