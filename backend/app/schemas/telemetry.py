from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any
from datetime import datetime, timezone

class SecurityEventCreate(BaseModel):
    timestamp: Optional[datetime] = Field(default_factory=lambda: datetime.now(timezone.utc), description="Event creation timestamp")
    source: str = Field(..., examples=["web"], description="Originating subsystem (web, api, auth_service, network)")
    event_type: str = Field(..., examples=["login_failed"], description="Standard event type classification")
    username: Optional[str] = Field(None, examples=["demo_user"], description="Associated username if known")
    source_ip: str = Field(..., examples=["192.168.1.105"], description="Source IPv4 or IPv6 address")
    resource: str = Field(..., examples=["/api/v1/auth/login"], description="URI or operational target")
    severity: str = Field(default="info", examples=["medium"], description="info, low, medium, high, critical")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Arbitrary JSON contextual attributes")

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

