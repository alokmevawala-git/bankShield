from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import List

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.grc import SecurityControl, Vulnerability
from app.services.grc_catalog import CATALOG

router = APIRouter(prefix="/grc", tags=["GRC & Compliance"])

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
    """Which controls BankShield helps with, how far, and what is missing. Not proof of compliance (docs/13)."""
    return [c._asdict() for c in CATALOG]

@router.get("/vulnerabilities")
def get_vulnerabilities(
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns catalog of known vulnerabilities tracked in the platform."""
    return db.query(Vulnerability).all()

