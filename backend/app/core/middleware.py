import ipaddress
import logging
import threading
import time
from typing import Dict, Set, Optional
from datetime import datetime, timezone
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from app.core.config import settings
from app.core.database import SessionLocal
from app.core.security import is_ingest_token
from app.correlation.entities import normalize_ip
from app.models.ips import BlockedIP

log = logging.getLogger("bankshield.ips")

def is_trusted_proxy(ip: str) -> bool:
    address = normalize_ip(ip)
    return address is not None and any(
        ipaddress.ip_address(address) in ipaddress.ip_network(n, strict=False) for n in settings.TRUSTED_PROXIES)


class IPSFirewallCache:
    """In-memory copy of the block list, so that a request needs no database.

    If the database is down, the last known list stays in force: known attackers stay blocked and everyone else gets through
    (fail open for unknown clients). Refusing everyone would turn a database failure into an outage of the whole API.
    """
    _blocked_ips: Set[str] = set()
    _expires: Dict[str, datetime] = {}  # only blocks that end; checked here, so a block ends on time without the database
    _last_sync: float = 0.0
    _sync_interval_seconds: float = 30.0
    _retry_seconds: float = 5.0  # after a failure; trying at every request would make every request wait
    _sync_lock = threading.Lock()
    _list_lock = threading.Lock()  # addresses and end times change together: half a change would look like a block without an end
    _changes: int = 0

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
    def is_due(cls) -> bool:
        return time.time() - cls._last_sync >= cls._sync_interval_seconds

    @classmethod
    def sync_cache(cls, force: bool = False) -> bool:
        """Loads the active entries from PostgreSQL if it is time to. False if that failed; the old list then stays.
        Only one caller loads, the others go on with the list they have."""
        if not force and not cls.is_due():
            return True
        if not cls._sync_lock.acquire(blocking=force):
            return True
        try:
            cls._last_sync = time.time()
            changes = cls._changes
            with SessionLocal() as db:
                now = datetime.now(timezone.utc)
                blocked, expires = set(), {}
                for record in db.query(BlockedIP).filter(BlockedIP.is_active == True):
                    end = cls._utc(record.expires_at)
                    if end is not None and end <= now:
                        record.is_active = False
                        continue
                    key = cls._key(record.ip_address)
                    blocked.add(key)
                    if end is not None:
                        expires[key] = end
                db.commit()
            with cls._list_lock:
                if changes == cls._changes:
                    cls._blocked_ips, cls._expires = blocked, expires
                else:  # an address was blocked or released meanwhile, so what we read may be older than what we have
                    cls._last_sync = 0.0
            return True
        except Exception as error:
            cls._last_sync = time.time() - cls._sync_interval_seconds + cls._retry_seconds
            log.error("The block list could not be refreshed, the last known one stays in force (%s blocked): %s",
                      len(cls._blocked_ips), type(error).__name__)
            return False
        finally:
            cls._sync_lock.release()

    @staticmethod
    def _utc(moment: Optional[datetime]) -> Optional[datetime]:
        return moment.replace(tzinfo=timezone.utc) if moment is not None and moment.tzinfo is None else moment

    @classmethod
    def is_blocked(cls, ip: str) -> bool:
        cls.sync_cache()
        key = cls._key(ip)
        end = cls._expires.get(key)
        return key in cls._blocked_ips and (end is None or end > datetime.now(timezone.utc))

    @classmethod
    def add(cls, ip: str, expires_at: Optional[datetime] = None) -> None:
        key = cls._key(ip)
        with cls._list_lock:
            cls._changes += 1
            if expires_at is None:
                cls._expires.pop(key, None)
            else:
                cls._expires[key] = cls._utc(expires_at)
            cls._blocked_ips.add(key)

    @classmethod
    def active(cls) -> Dict[str, Optional[datetime]]:
        """Every blocked address and when its block ends (None: never)."""
        now = datetime.now(timezone.utc)
        with cls._list_lock:
            ends = {ip: cls._expires.get(ip) for ip in cls._blocked_ips}
        return {ip: end for ip, end in ends.items() if end is None or end > now}

    @classmethod
    def remove(cls, ip: str) -> None:
        with cls._list_lock:
            cls._changes += 1
            cls._blocked_ips.discard(cls._key(ip))
            cls._expires.pop(cls._key(ip), None)

    @classmethod
    def clear(cls) -> None:
        with cls._list_lock:
            cls._changes += 1
            cls._blocked_ips.clear()
            cls._expires.clear()
            cls._last_sync = 0.0


class IPSFirewallMiddleware(BaseHTTPMiddleware):
    """
    Perimeter IPS Firewall Middleware.
    Inspects all inbound HTTP requests before routing.
    If the client IP is in active quarantine, drops request immediately with HTTP 403 Forbidden.
    Only exceptions, both with the service token: sending security events and fetching the block list.
    """

    BYPASS_PATHS = {
        "/health",
        "/docs",
        "/redoc",
        "/openapi.json",
        "/api/v1/openapi.json",
        "/favicon.ico"
    }

    SERVICE_REQUESTS = {("POST", f"{settings.API_V1_STR}/events"), ("GET", f"{settings.API_V1_STR}/ips/blocklist")}

    @classmethod
    def is_trusted_service(cls, request: Request) -> bool:
        """A request of a monitored server that holds the service token. Quarantine must not cut off our own telemetry:
        an attack from (or behind the same address as) that server would otherwise blind detection, and the server
        would miss new blocks and releases."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        return ((request.method, request.url.path) in cls.SERVICE_REQUESTS
                and scheme.lower() == "bearer" and is_ingest_token(token.strip()))

    async def dispatch(self, request: Request, call_next):
        # Whitelisted endpoints are never blocked
        if request.url.path in self.BYPASS_PATHS:
            return await call_next(request)

        client_ip = IPSFirewallCache.get_client_ip(request)

        # The refresh can wait for the database, so it runs in a thread: other requests go on meanwhile
        if IPSFirewallCache.is_due():
            await run_in_threadpool(IPSFirewallCache.sync_cache)
        # Check quarantine status
        if IPSFirewallCache.is_blocked(client_ip) and not self.is_trusted_service(request):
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

