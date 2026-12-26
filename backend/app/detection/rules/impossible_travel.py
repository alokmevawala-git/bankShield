"""Impossible travel (P3.5, small version): one user logs in from two places too far apart for the time between.

Locations come from app/detection/ip_locations.json, a made-up table for the lab's address ranges. This shows that the
logic works, not how accurate it would be with real addresses. For real use, replace locate() with a GeoIP lookup.

Any "geo" value inside an event is ignored on purpose. In the lab only attack events carry one, so reading it would
leak the label, and in general a sender could forge it.
"""
import ipaddress
import json
from datetime import timedelta
from math import asin, cos, radians, sin, sqrt
from pathlib import Path
from typing import Any, Dict, NamedTuple, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.telemetry import SecurityEvent

MAX_SPEED_KMH = 900     # about the cruising speed of an airliner
MIN_DISTANCE_KM = 500   # IP locations are rough, so nearby places never count as travel
LOOKBACK_HOURS = 24     # no two places on Earth are more than about 22 hours apart at this speed


class Place(NamedTuple):
    city: str
    lat: float
    lon: float


_TABLE = json.loads((Path(__file__).resolve().parent.parent / "ip_locations.json").read_text(encoding="utf-8"))
_NETWORKS = [(ipaddress.ip_network(n["cidr"]), Place(n["city"], n["lat"], n["lon"])) for n in _TABLE["networks"]]


def locate(ip: str) -> Optional[Place]:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((place for network, place in _NETWORKS if address in network), None)


def distance_km(a: Place, b: Place) -> float:
    """Great-circle distance (haversine)."""
    lat1, lon1, lat2, lon2 = map(radians, (a.lat, a.lon, b.lat, b.lon))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * asin(sqrt(h))


def evaluate_impossible_travel(event: SecurityEvent, db: Session) -> Optional[Dict[str, Any]]:
    """Compares a successful login with the user's previous one that has a known location."""
    if event.event_type != "login_success" or not event.username:
        return None
    here = locate(event.source_ip)
    if here is None:
        return None

    earlier = db.query(SecurityEvent.source_ip, SecurityEvent.timestamp).filter(
        SecurityEvent.event_type == "login_success",
        func.lower(SecurityEvent.username) == event.username.lower(),
        SecurityEvent.id != event.id,
        SecurityEvent.timestamp <= event.timestamp,
        SecurityEvent.timestamp >= event.timestamp - timedelta(hours=LOOKBACK_HOURS),
    ).order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()).limit(50)
    for ip, timestamp in earlier:
        there = locate(ip)
        if there is None:
            continue
        distance = distance_km(there, here)
        seconds = (event.timestamp.replace(tzinfo=None) - timestamp.replace(tzinfo=None)).total_seconds()
        if distance < MIN_DISTANCE_KM or distance <= MAX_SPEED_KMH * seconds / 3600:
            return None
        return {
            "rule_name": "IMPOSSIBLE_TRAVEL",
            "severity": "high",
            # Kept at 0.75 so that no user reaches the auto-quarantine score: when the real user logs in again after
            # an attacker, this rule fires on the real user's address.
            "confidence_score": 0.75,
            "description": f"User '{event.username}' logged in from {here.city} ({event.source_ip}) {seconds / 60:.0f} min after {there.city} ({ip}), {distance:.0f} km away."
        }
    return None
