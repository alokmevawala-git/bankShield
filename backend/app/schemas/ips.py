from pydantic import BaseModel, Field, ConfigDict
from typing import Optional
from datetime import datetime

class BlockedIPCreate(BaseModel):
    ip_address: str = Field(..., examples=["192.168.1.100"], description="IPv4 or IPv6 address to quarantine")
    reason: str = Field(..., examples=["Command injection attempt detected"], description="Reason for ban")
    quarantined_by: Optional[str] = Field("SOC-Analyst", description="Quarantine initiator identity")
    expires_in_hours: Optional[int] = Field(2, description="Duration in hours for the ban (default 2, None for permanent)")

class BlockedIPOut(BaseModel):
    id: int
    ip_address: str
    reason: str
    source_detection_id: Optional[int] = None
    quarantined_by: str
    is_active: bool
    created_at: datetime
    expires_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)

class ActiveBlock(BaseModel):
    ip_address: str
    expires_at: Optional[datetime] = None

class BlockedIPStatus(BaseModel):
    ip_address: str
    is_blocked: bool
    reason: Optional[str] = None
    expires_at: Optional[datetime] = None

