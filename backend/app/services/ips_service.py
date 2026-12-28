import ipaddress
from datetime import datetime, timezone, timedelta
from typing import Optional, List
from sqlalchemy import select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from app.models.ips import BlockedIP
from app.models.incident import IncidentNote
from app.models.audit import AuditLog
from app.core.config import settings
from app.core.middleware import IPSFirewallCache
from app.correlation.entities import normalize_ip


def is_protected(ip_address: str) -> bool:
    """On the allow-list: blocking it would cut off our own systems or staff."""
    try:
        address = ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    networks = [ipaddress.ip_network(n, strict=False) for n in settings.QUARANTINE_ALLOW_LIST]
    return any(address in n for n in networks if n.version == address.version)

AUTOMATIC = "SOAR-Auto-IPS"


class IPSService:
    @staticmethod
    def quarantine_ip(
        ip_address: str,
        reason: str,
        quarantined_by: str = AUTOMATIC,
        expires_in_hours: Optional[int] = 2,
        source_detection_id: Optional[int] = None,
        incident_id: Optional[int] = None,
        db: Session = None,
        actor_address: Optional[str] = None
    ) -> BlockedIP:
        """
        Quarantines an offending IP address in PostgreSQL and updates the live in-memory firewall cache.
        actor_address: where a person's request came from. For automatic blocks the audit record holds the blocked address.
        """
        if not ip_address:
            raise ValueError("IP address is required for quarantine")
        ip_address = normalize_ip(ip_address) or ip_address  # one record per address, however it is written
        if is_protected(ip_address):
            raise ValueError(f"{ip_address} is on the quarantine allow-list")

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=expires_in_hours) if expires_in_hours else None

        # Two events can block the same address at the same moment. The second one waits here and then updates the record.
        insert = (postgresql if db.get_bind().dialect.name == "postgresql" else sqlite).insert(BlockedIP)
        db.execute(insert.values(ip_address=ip_address, reason=reason, quarantined_by=quarantined_by, is_active=True, created_at=now).on_conflict_do_nothing())
        record = db.scalars(select(BlockedIP).where(BlockedIP.ip_address == ip_address)
                            .with_for_update().execution_options(populate_existing=True)).one()
        by_a_person = record.is_active and record.quarantined_by not in (AUTOMATIC, quarantined_by)
        if quarantined_by == AUTOMATIC and by_a_person and (record.expires_at is None or record.expires_at > expires_at):
            db.commit()  # a person decided on a longer block; an automatic one must not shorten it
            return record
        record.is_active = True
        record.reason = reason
        record.quarantined_by = quarantined_by
        record.expires_at = expires_at
        if source_detection_id:
            record.source_detection_id = source_detection_id

        # Audit log the action
        audit = AuditLog(
            actor_username=quarantined_by,
            action="IPS_IP_QUARANTINED",
            resource=f"/api/v1/ips/blocked/{ip_address}",
            result="SUCCESS",
            ip_address=actor_address or ip_address,
            details={
                "reason": reason,
                "expires_at": expires_at.isoformat() if expires_at else None,
                "source_detection_id": source_detection_id
            }
        )
        db.add(audit)
        if incident_id:
            until = f" until {expires_at:%Y-%m-%d %H:%M} UTC" if expires_at else ""
            db.add(IncidentNote(incident_id=incident_id, note=f"[SOAR] {ip_address} was blocked{until}. {reason}."))
        db.commit()
        db.refresh(record)

        # Update in-memory firewall cache immediately
        IPSFirewallCache.add(ip_address, expires_at)

        return record

    @staticmethod
    def unblock_ip(ip_address: str, actor_username: str, db: Session, actor_address: Optional[str] = None) -> bool:
        """
        Releases an IP address from active quarantine.
        """
        # Also the spelling as given: older records were stored that way.
        spellings = {ip_address, normalize_ip(ip_address) or ip_address}
        records = db.query(BlockedIP).filter(
            BlockedIP.ip_address.in_(spellings),
            BlockedIP.is_active == True
        ).all()

        if not records:
            return False

        for record in records:
            record.is_active = False
        audit = AuditLog(
            actor_username=actor_username,
            action="IPS_IP_UNBLOCKED",
            resource=f"/api/v1/ips/blocked/{ip_address}",
            result="SUCCESS",
            ip_address=actor_address or ip_address,
            details={"unblocked_by": actor_username}
        )
        db.add(audit)
        db.commit()

        # Evict from in-memory firewall cache
        IPSFirewallCache.remove(ip_address)
        return True

    @staticmethod
    def list_blocked_ips(db: Session, active_only: bool = False) -> List[BlockedIP]:
        """Returns list of blocked IP records."""
        query = db.query(BlockedIP)
        if active_only:
            query = query.filter(BlockedIP.is_active == True)
        return query.order_by(BlockedIP.created_at.desc()).all()
