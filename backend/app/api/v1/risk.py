from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.risk import EntityRisk, RiskContribution
from app.risk.engine import current

router = APIRouter(prefix="/risk", tags=["Entity Risk"], dependencies=[Depends(require_roles(["analyst", "manager", "administrator"]))])
Kind = Literal["user", "ip", "account", "host"]  # host: only with CORRELATION_MACHINES


@router.get("/entities")
def riskiest_entities(kind: Kind | None = None, limit: int = Query(20, ge=1, le=200), db: Session = Depends(get_db)):
    """Users, addresses and accounts with the highest risk now, each with its explanation."""
    query = db.query(EntityRisk)
    if kind:
        query = query.filter(EntityRisk.kind == kind)
    now = datetime.now(timezone.utc)
    return [current(row, now) for row in query.order_by(EntityRisk.rank.desc()).limit(limit)]


@router.get("/entities/{kind}/{value:path}")
def entity_risk(kind: Kind, value: str, limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    """One entity with the newest events that added to its risk."""
    row = db.query(EntityRisk).filter(EntityRisk.kind == kind, EntityRisk.value == value.casefold()).first()
    if not row:
        raise HTTPException(status_code=404, detail="No risk recorded for this entity")
    events = db.query(RiskContribution).filter(RiskContribution.kind == kind, RiskContribution.value == row.value).order_by(
        RiskContribution.event_time.desc(), RiskContribution.id.desc()).limit(limit)
    return {**current(row, datetime.now(timezone.utc)), "contributions": [
        {"event_id": c.event_id, "detection_id": c.detection_id, "time": c.event_time, "rule_name": c.rule_name, "tactic": c.tactic,
         "points": c.points, "score_after": round(c.score_after, 1)} for c in events]}
