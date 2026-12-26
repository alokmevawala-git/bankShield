import ipaddress
import time
from typing import Set, Optional
from datetime import datetime, timezone
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.database import SessionLocal
from app.core.security import is_ingest_token
from app.correlation.entities import normalize_ip
from app.models.ips import BlockedIP

def is_trusted_proxy(ip: str) -> bool:
    address = normalize_ip(ip)
    return address is not None and any(
        ipaddress.ip_address(address) in ipaddress.ip_network(n, strict=False) for n in settings.TRUSTED_PROXIES)


class IPSFirewallCache:
    """Thread-safe in-memory cache for ultra-low latency IP quarantine checks."""
    _blocked_ips: Set[str] = set()
    _last_sync: float = 0.0
    _sync_interval_seconds: float = 30.0

    @classmethod
    def get_client_ip(cls, request: Request) -> str:
        """The address that connected, or the one a trusted proxy reports for it.

        Each proxy appends the address it saw, so the header is read from the right and only as far as we trust it.
        Everything to the left was written by the client and can be made up.
        """
        client = request.client.host if request.client else "unknown"
        # All copies of the header: a client may send its own next to the one the proxy adds.
        hops = [hop.strip() for value in request.headers.getlist("x-forwarded-for") for hop in value.split(",")]
        while hops and is_trusted_proxy(client):
            hop = normalize_ip(hops.pop())
            if hop is None:  # not an address: keep the last one we could verify
                break
            client = hop
        return normalize_ip(client) or client

    @staticmethod
    def _key(ip: str) -> str:
        """One spelling per address, so ::ffff:1.2.3.4 cannot pass a block on 1.2.3.4."""
        return normalize_ip(ip) or ip

    @classmethod
    def sync_cache(cls, force: bool = False) -> None:
        """Syncs in-memory blocklist with active entries in PostgreSQL."""
        now = time.time()
        if not force and (now - cls._last_sync < cls._sync_interval_seconds):
            return

        db: Optional[Session] = None
        try:
            db = SessionLocal()
            current_time = datetime.now(timezone.utc)
            active_records = db.query(BlockedIP).filter(
                BlockedIP.is_active == True
            ).all()

            valid_ips = set()
            for record in active_records:
                if record.expires_at is None:
                    valid_ips.add(cls._key(record.ip_address))
                else:
                    # Ensure timezone awareness comparison
                    exp = record.expires_at
                    if exp.tzinfo is None:
                        exp = exp.replace(tzinfo=timezone.utc)
                    if exp > current_time:
                        valid_ips.add(cls._key(record.ip_address))
                    else:
                        # Expired: mark inactive
                        record.is_active = False
            
            db.commit()
            cls._blocked_ips = valid_ips
            cls._last_sync = now
        except Exception as e:
            # Fail closed or keep existing cache if DB is temporarily unreachable
            print(f"[!] Warning: Failed to sync IPS firewall cache: {e}")
        finally:
            if db:
                db.close()

    @classmethod
    def is_blocked(cls, ip: str) -> bool:
        cls.sync_cache()
        return cls._key(ip) in cls._blocked_ips

    @classmethod
    def add(cls, ip: str) -> None:
        cls._blocked_ips.add(cls._key(ip))

    @classmethod
    def remove(cls, ip: str) -> None:
        cls._blocked_ips.discard(cls._key(ip))

    @classmethod
    def clear(cls) -> None:
        cls._blocked_ips.clear()
        cls._last_sync = 0.0


class IPSFirewallMiddleware(BaseHTTPMiddleware):
    """
    Perimeter IPS Firewall Middleware.
    Inspects all inbound HTTP requests before routing.
    If the client IP is in active quarantine, drops request immediately with HTTP 403 Forbidden.
    Only exception: security events sent with the ingestion service token.
    """

    BYPASS_PATHS = {
        "/health",
        "/docs",
        "/redoc",
        "/openapi.json",
        "/api/v1/openapi.json",
        "/favicon.ico"
    }

    @staticmethod
    def is_trusted_event(request: Request) -> bool:
        """An event from a sender that holds the service token. Quarantine must not cut off our own telemetry:
        an attack from (or behind the same address as) a monitored server would otherwise blind detection."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        return (request.method == "POST" and request.url.path == f"{settings.API_V1_STR}/events"
                and scheme.lower() == "bearer" and is_ingest_token(token.strip()))

    async def dispatch(self, request: Request, call_next):
        # Whitelisted endpoints are never blocked
        if request.url.path in self.BYPASS_PATHS:
            return await call_next(request)

        client_ip = IPSFirewallCache.get_client_ip(request)

        # Check quarantine status
        if IPSFirewallCache.is_blocked(client_ip) and not self.is_trusted_event(request):
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "IP address quarantined by BankShield Active IPS Defense.",
                    "ip": client_ip,
                    "status": "blocked",
                    "code": "SECURITY_QUARANTINE"
                }
            )

        # Pass through cleanly to upstream handlers
        return await call_next(request)

