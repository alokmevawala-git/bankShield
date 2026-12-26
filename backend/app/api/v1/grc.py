from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import List

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.grc import SecurityControl, Vulnerability

router = APIRouter(prefix="/grc", tags=["GRC & Compliance"])

GRC_MAPPING_CATALOG = [
    {
        "framework": "NIST CSF",
        "control_id": "PR.AC-1",
        "name": "Identity & Credential Management",
        "bankshield_mechanism": "JWT stateless tokens, bcrypt cryptographic password hashing, zero credential leaks.",
        "detection_rule": "BRUTE_FORCE_SUSPECTED"
    },
    {
        "framework": "NIST CSF",
        "control_id": "PR.AC-4",
        "name": "Access Permissions & Least Privilege",
        "bankshield_mechanism": "Role-Based Access Control enforcing analyst vs manager approvals.",
        "detection_rule": "PRIVILEGED_ACCESS_ABUSE"
    },
    {
        "framework": "NIST CSF",
        "control_id": "DE.AE-1",
        "name": "Anomaly and Event Baselining",
        "bankshield_mechanism": "Transaction velocity checks, sliding window detection engine.",
        "detection_rule": "TRANSACTION_VELOCITY_BURST"
    },
    {
        "framework": "NIST CSF",
        "control_id": "RS.AN-1",
        "name": "Analysis of Security Events",
        "bankshield_mechanism": "Automated incident generation (Score >= 60) and 6-state triage workflow.",
        "detection_rule": "ALL_DETECTIONS"
    },
    {
        "framework": "PCI-DSS v4.0",
        "control_id": "Req-10.2.1",
        "name": "Audit Logging of Individual Access",
        "bankshield_mechanism": "audit_logs table (logins, incident and quarantine actions) with a hash chain and signed digests outside the database, so changes are noticed.",
        "detection_rule": "N/A"
    },
    {
        "framework": "PCI-DSS v4.0",
        "control_id": "Req-11.4",
        "name": "Intrusion Detection & Web Attack Monitoring",
        "bankshield_mechanism": "SQL Injection regex pattern scanner and privileged escalation interceptor.",
        "detection_rule": "SQL_INJECTION_INDICATOR"
    }
]

@router.get("/controls")
def get_compliance_controls(
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns stored GRC framework controls."""
    return db.query(SecurityControl).all()

@router.get("/matrix")
def get_control_matrix(
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns the matrix cross-referencing BankShield detections to NIST and PCI-DSS."""
    return GRC_MAPPING_CATALOG

@router.get("/vulnerabilities")
def get_vulnerabilities(
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns catalog of known vulnerabilities tracked in the platform."""
    return db.query(Vulnerability).all()

