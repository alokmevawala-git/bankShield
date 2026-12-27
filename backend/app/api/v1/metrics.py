"""Figures for the live charts of the console (P7.7)."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Integer, cast, extract, func
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.detection import Detection
from app.models.incident import Incident
from app.models.risk import EntityRisk
from app.models.telemetry import SecurityEvent
from app.risk.config import ACTIVE as RISK
from app.risk.engine import current
from app.services.incident_service import FALSE_POSITIVE, TRUE_POSITIVE

router = APIRouter(prefix="/metrics", tags=["Live Figures"], dependencies=[Depends(require_roles(["analyst", "manager", "administrator"]))])
STEPS = {"1h": (60, 60), "24h": (1800, 48), "7d": (10800, 56)}  # seconds per step, steps


@router.get("/live")
def live(window: Literal["1h", "24h", "7d"] = "1h", entities: int = Query(8, ge=1, le=20), db: Session = Depends(get_db)):
    """Events, alerts and verdicts over time, and the highest risk now. An alert counts at the time of its event.
    Precision at a step is the share of real attacks among all verdicts given until then."""
    seconds, steps = STEPS[window]
    now = datetime.now(timezone.utc)
    last = int(now.timestamp()) // seconds  # the step that is still filling up
    first = last - steps + 1
    since = datetime.fromtimestamp(first * seconds, timezone.utc)

    def per_step(column, *more, join=None):
        step = cast(func.floor(extract("epoch", column) / seconds), Integer)
        query = db.query(step, *more, func.count())
        if join is not None:
            query = query.select_from(Detection).join(join)
        return query.filter(column >= since, column <= now).group_by(step, *more).all()

    events = dict(per_step(SecurityEvent.timestamp))
    alerts = dict(per_step(SecurityEvent.timestamp, join=SecurityEvent))
    judged = {(s, v): n for s, v, n in per_step(Incident.verdict_at, Incident.verdict)}
    before = dict(db.query(Incident.verdict, func.count()).filter(Incident.verdict_at < since).group_by(Incident.verdict).all())
    real, false = before.get(TRUE_POSITIVE, 0), before.get(FALSE_POSITIVE, 0)
    series = []
    for s in range(first, last + 1):
        t, f = judged.get((s, TRUE_POSITIVE), 0), judged.get((s, FALSE_POSITIVE), 0)
        real, false = real + t, false + f
        series.append({"time": datetime.fromtimestamp(s * seconds, timezone.utc), "events": events.get(s, 0), "alerts": alerts.get(s, 0),
                       "true_positives": t, "false_positives": f, "precision": real / (real + false) if real + false else None})
    riskiest = [current(row, now) for row in db.query(EntityRisk).order_by(EntityRisk.rank.desc()).limit(entities)]
    visible = db.query(func.count(Incident.id)).filter(Incident.merged_into_id.is_(None))
    return {
        "window": window, "step_seconds": seconds, "now": now, "series": series,
        "riskiest": [{k: r[k] for k in ("kind", "value", "score", "level", "incident_id")} for r in riskiest],
        "ticket_limit": RISK.ticket,
        "open_incidents": visible.filter(Incident.status.not_in(("RESOLVED", "CLOSED"))).scalar(),
        "unjudged_incidents": visible.filter(Incident.verdict.is_(None)).scalar(),
        "verdicts": {"true_positives": real, "false_positives": false},
    }
