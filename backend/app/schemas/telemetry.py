import logging
from math import isfinite
from pydantic import BaseModel, Field, ConfigDict, field_validator, model_validator
from typing import Literal, Optional, Dict, Any
from datetime import datetime, timedelta, timezone

MAX_DEPTH = 10
# Senders deliver late after an outage, but never early. A wrong date harms more than its own event: risk points fade
# relative to the newest event of an address, so one event from 2099 would make all real alerts after it count for nothing.
MAX_AHEAD = timedelta(minutes=5)
MAX_AGE = timedelta(days=5 * 365)
CLAIMED_TIME = "bankshield.claimed_time"

def _storable(value: Any) -> Any:
    """Refuses what PostgreSQL cannot store or JSON cannot return: one such event would break every page that lists it."""
    todo = [(value, 0)]
    while todo:
        item, depth = todo.pop()
        if depth > MAX_DEPTH:
            raise ValueError(f"nested deeper than {MAX_DEPTH} levels")
        if isinstance(item, str) and ("\x00" in item or any("\ud800" <= c <= "\udfff" for c in item)):
            raise ValueError("contains a NUL character or half of a surrogate pair")
        if isinstance(item, float) and not isfinite(item):
            raise ValueError("NaN and Infinity are not valid JSON numbers")
        if isinstance(item, dict):
            todo += [(x, depth + 1) for pair in item.items() for x in pair]
        elif isinstance(item, list):
            todo += [(x, depth + 1) for x in item]
    return value

class SecurityEventCreate(BaseModel):
    """Limits are the column sizes. A sender must shorten longer values itself and keep the full text in metadata."""
    timestamp: Optional[datetime] = Field(default_factory=lambda: datetime.now(timezone.utc), description="Event creation timestamp")
    source: str = Field(..., min_length=1, max_length=50, examples=["web"], description="Originating subsystem (web, api, auth_service, network)")
    event_type: str = Field(..., min_length=1, max_length=50, examples=["login_failed"], description="Standard event type classification")
    username: Optional[str] = Field(None, max_length=50, examples=["demo_user"], description="Associated username if known")
    source_ip: str = Field(..., min_length=1, max_length=45, examples=["192.168.1.105"], description="Source IPv4 or IPv6 address")
    resource: str = Field(..., max_length=255, examples=["/api/v1/auth/login"], description="URI or operational target")
    severity: Literal["info", "low", "medium", "high", "critical"] = Field(default="info", examples=["medium"])
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Arbitrary JSON contextual attributes")

    @field_validator("severity", mode="before")
    @classmethod
    def _any_case(cls, v: Any) -> Any:
        return v.lower() if isinstance(v, str) else v

    @field_validator("source", "event_type", "username", "source_ip", "resource", "metadata")
    @classmethod
    def _only_storable(cls, v: Any) -> Any:
        return _storable(v)

    @model_validator(mode="after")
    def _plausible_time(self) -> "SecurityEventCreate":
        """An impossible time is replaced by the time of arrival and kept in the metadata. Refusing the event instead would
        make us blind to a sender with a wrong clock. A time without a zone is UTC."""
        now = datetime.now(timezone.utc)
        claimed = self.timestamp or now
        if claimed.tzinfo is None:
            claimed = claimed.replace(tzinfo=timezone.utc)
        if now - MAX_AGE <= claimed <= now + MAX_AHEAD:
            self.timestamp = claimed.astimezone(timezone.utc)
        else:
            self.timestamp = now
            self.metadata = {**(self.metadata or {}), CLAIMED_TIME: claimed.isoformat()}
            logging.getLogger("bankshield.ingest").warning("An event from %s claims to be from %s; the time of arrival is used", self.source, claimed.isoformat())
        return self

class SecurityEventOut(BaseModel):
    id: int
    timestamp: datetime
    source: str
    event_type: str
    username: Optional[str]
    source_ip: str
    resource: str
    severity: str
    metadata: Optional[Dict[str, Any]] = Field(default=None, alias="metadata_json")

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

class EventStatsSummary(BaseModel):
    total_events: int
    severity_breakdown: Dict[str, int]
    top_event_types: Dict[str, int]
    recent_activity_window_minutes: int

