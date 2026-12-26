from sqlalchemy import Column, Integer, String, Text, DateTime
from sqlalchemy.sql import func
from app.core.database import Base

class SecurityControl(Base):
    __tablename__ = "controls"

    id = Column(Integer, primary_key=True, index=True)
    framework = Column(String(50), nullable=False, index=True)   # NIST CSF 2.0, PCI DSS v4.0.1
    control_id = Column(String(30), nullable=False, index=True)  # PR.AA-03, 10.3.4
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(50), unique=True, index=True, nullable=True)  # CVE-2024-XXXX
    title = Column(String(200), nullable=False)
    severity = Column(String(20), nullable=False)                        # Low, Medium, High, Critical
    status = Column(String(30), default="IDENTIFIED")                    # IDENTIFIED, REMEDIATING, MITIGATED
    created_at = Column(DateTime(timezone=True), server_default=func.now())

