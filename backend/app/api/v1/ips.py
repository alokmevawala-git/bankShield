import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session
from typing import List

from app.core.database import get_db
from app.core.deps import require_ingest_token, require_roles
from app.models.user import User
from app.schemas.ips import ActiveBlock, BlockedIPCreate, BlockedIPOut, BlockedIPStatus
from app.services.ips_service import IPSService
from app.core.middleware import IPSFirewallCache

router = APIRouter(prefix="/ips", tags=["Active IPS Defense"])

@router.get("/blocked", response_model=List[BlockedIPOut])
def get_blocked_ips(
    active_only: bool = Query(True, description="Filter for active bans only"),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Lists all IP addresses quarantined by the IPS perimeter firewall."""
    return IPSService.list_blocked_ips(db=db, active_only=active_only)

@router.get("/blocklist", response_model=List[ActiveBlock], dependencies=[Depends(require_ingest_token)])
def get_block_list():
    """For monitored servers that enforce the blocks themselves: the active blocks and their ends, nothing else.
    Read from memory, so it also works while the database is down. Not recorded, because it is fetched every few seconds."""
    return [ActiveBlock(ip_address=ip, expires_at=end) for ip, end in sorted(IPSFirewallCache.active().items())]

@router.post("/block", response_model=BlockedIPOut, status_code=status.HTTP_201_CREATED)
def manual_block_ip(
    payload: BlockedIPCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Allows SOC Analysts or Admins to manually quarantine a hostile IP address."""
    try:
        return IPSService.quarantine_ip(
            ip_address=payload.ip_address,
            reason=payload.reason,
            quarantined_by=f"{current_user.role}:{current_user.username}",
            expires_in_hours=payload.expires_in_hours,
            db=db,
            actor_address=IPSFirewallCache.get_client_ip(request)
        )
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error))

@router.delete("/unblock/{ip_address}")
def unblock_ip(
    ip_address: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Releases an IP address from the perimeter firewall quarantine."""
    success = IPSService.unblock_ip(
        ip_address=ip_address,
        actor_username=f"{current_user.role}:{current_user.username}",
        db=db,
        actor_address=IPSFirewallCache.get_client_ip(request)
    )
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No active quarantine found for IP {ip_address}"
        )
    return {
        "status": "success",
        "message": f"IP {ip_address} successfully unblocked and removed from perimeter firewall."
    }

@router.get("/status/{ip_address}", response_model=BlockedIPStatus)
def check_ip_status(
    ip_address: str,
    _user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Checks whether an IP address is currently blocked by the in-memory perimeter firewall."""
    try:
        ipaddress.ip_address(ip_address.strip())
    except ValueError as error:  # "not blocked" would be a wrong answer about something that is no address
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error))
    is_blocked = IPSFirewallCache.is_blocked(ip_address)
    return BlockedIPStatus(
        ip_address=ip_address,
        is_blocked=is_blocked
    )

