import ipaddress
from pydantic import BaseModel, Field, ConfigDict, field_validator
from typing import Optional
from datetime import datetime

class BlockedIPCreate(BaseModel):
    ip_address: str = Field(..., examples=["192.168.1.100"], description="IPv4 or IPv6 address to quarantine")
    reason: str = Field(..., max_length=255, examples=["Command injection attempt detected"], description="Reason for ban")
    quarantined_by: Optional[str] = Field("SOC-Analyst", description="Quarantine initiator identity")
    expires_in_hours: Optional[int] = Field(2, ge=1, le=24 * 365, description="Duration in hours for the ban (default 2, None for permanent)")

    @field_validator("ip_address")
    @classmethod
    def _an_address(cls, v: str) -> str:
        ipaddress.ip_address(v.strip())  # anything else would be stored as a block that never matches
        return v.strip()

    @field_validator("reason")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("a reason is needed")
        return v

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

