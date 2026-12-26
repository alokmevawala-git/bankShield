from datetime import datetime, timezone, timedelta
from typing import Optional, List
from sqlalchemy.orm import Session

from app.models.ips import BlockedIP
from app.models.detection import Detection, RiskScore
from app.models.correlation import IncidentMember
from app.models.incident import Incident, IncidentNote
from app.models.audit import AuditLog
from app.core.middleware import IPSFirewallCache

AUTO_BAN_RISK_THRESHOLD = 85.0

class IPSService:
    @staticmethod
    def quarantine_ip(
        ip_address: str,
        reason: str,
        quarantined_by: str = "SOAR-Auto-IPS",
        expires_in_hours: Optional[int] = 2,
        source_detection_id: Optional[int] = None,
        db: Session = None
    ) -> BlockedIP:
        """
        Quarantines an offending IP address in PostgreSQL and updates the live in-memory firewall cache.
        """
        if not ip_address:
            raise ValueError("IP address is required for quarantine")

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=expires_in_hours) if expires_in_hours else None

        record = db.query(BlockedIP).filter(BlockedIP.ip_address == ip_address).first()
        if record:
            record.is_active = True
            record.reason = reason
            record.quarantined_by = quarantined_by
            record.expires_at = expires_at
            if source_detection_id:
                record.source_detection_id = source_detection_id
        else:
            record = BlockedIP(
                ip_address=ip_address,
                reason=reason,
                source_detection_id=source_detection_id,
                quarantined_by=quarantined_by,
                is_active=True,
                created_at=now,
                expires_at=expires_at
            )
            db.add(record)

        # Audit log the action
        audit = AuditLog(
            actor_username=quarantined_by,
            action="IPS_IP_QUARANTINED",
            resource=f"/api/v1/ips/blocked/{ip_address}",
            result="SUCCESS",
            ip_address=ip_address,
            details={
                "reason": reason,
                "expires_at": expires_at.isoformat() if expires_at else None,
                "source_detection_id": source_detection_id
            }
        )
        db.add(audit)
        db.commit()
        db.refresh(record)

        # Update in-memory firewall cache immediately
        IPSFirewallCache.add(ip_address)

        return record

    @staticmethod
    def unblock_ip(ip_address: str, actor_username: str, db: Session) -> bool:
        """
        Releases an IP address from active quarantine.
        """
        record = db.query(BlockedIP).filter(
            BlockedIP.ip_address == ip_address,
            BlockedIP.is_active == True
        ).first()

        if not record:
            return False

        record.is_active = False
        audit = AuditLog(
            actor_username=actor_username,
            action="IPS_IP_UNBLOCKED",
            resource=f"/api/v1/ips/blocked/{ip_address}",
            result="SUCCESS",
            ip_address=ip_address,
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

    @staticmethod
    def evaluate_auto_quarantine(
        detection: Detection,
        risk_score: RiskScore,
        db: Session
    ) -> Optional[BlockedIP]:
        """
        Triggered when a detection risk score is calculated. If score >= 85 or severity is CRITICAL,
        automatically quarantines the offending source IP.
        """
        if risk_score.composite_score < AUTO_BAN_RISK_THRESHOLD and detection.severity.lower() != "critical":
            return None

        if not detection.event or not detection.event.source_ip:
            return None

        offending_ip = detection.event.source_ip

        reason = (
            f"Auto-quarantine: {detection.rule_name} triggered with {risk_score.severity_label} "
            f"risk (score: {risk_score.composite_score:.1f})"
        )

        blocked_record = IPSService.quarantine_ip(
            ip_address=offending_ip,
            reason=reason,
            quarantined_by="SOAR-Auto-IPS",
            expires_in_hours=2,
            source_detection_id=detection.id,
            db=db
        )

        # Attach containment note to associated incident if present
        incident = db.query(Incident).join(IncidentMember).filter(IncidentMember.detection_id == detection.id).first()
        if incident:
            note = IncidentNote(
                incident_id=incident.id,
                author_username="system:soar_ips",
                note=(
                    f"[SOAR AUTO-MITIGATION] Offending IP {offending_ip} has been automatically quarantined "
                    f"by IPS Perimeter Firewall (Duration: 2 hours, Risk Score: {risk_score.composite_score:.1f})."
                )
            )
            db.add(note)
            db.commit()

        return blocked_record

