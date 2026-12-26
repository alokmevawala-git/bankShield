"""Limits on what a client can make the server do (P6.3): size of a request, and events per second."""
import logging
import threading
import time
from math import ceil
from typing import Dict, Tuple

from fastapi import Depends, HTTPException, Request, status
from starlette.responses import JSONResponse

from app.core.config import settings
from app.core.deps import require_ingest_token
from app.core.middleware import IPSFirewallCache

log = logging.getLogger("bankshield.ingest")


class BodyLimitMiddleware:
    """Refuses a larger body with 413 before anything parses it. The size is counted, because a client can lie about it.

    The rest of a somewhat larger body is read and thrown away: closing the connection at once would often destroy the answer
    before the client reads it.
    """
    DISCARD = 16  # times the limit; beyond that the connection is closed

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = settings.MAX_BODY_BYTES
        announced = dict(scope["headers"]).get(b"content-length", b"0")
        size, body, more = 0, b"", True
        if announced.isdigit() and int(announced) > limit * self.DISCARD:
            size, more = int(announced), False
        while more and size <= limit * self.DISCARD:
            message = await receive()
            if message["type"] != "http.request":  # the client went away
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            body = body + chunk if size <= limit else b""
            more = message.get("more_body", False)
        if size > limit:
            log.warning("Refused a request to %r: larger than %s bytes", scope["path"], limit)
            headers = {"Connection": "close"} if size > limit * self.DISCARD else None
            return await JSONResponse({"detail": f"Request body larger than {limit} bytes"}, 413, headers)(scope, receive, send)
        delivered = False

        async def replay():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        await self.app(scope, replay, send)


class RateLimiter:
    """Token bucket per sender: `rate` events per second on average, and up to `burst` at once."""
    MAX_SENDERS = 1000

    def __init__(self):
        self._buckets: Dict[str, Tuple[float, float]] = {}  # sender: (tokens left, at that time)
        self._lock = threading.Lock()
        self._warned = 0.0

    def wait_for(self, sender: str, rate: float, burst: int) -> float:
        """0 if the event may pass, else the seconds until the next one may."""
        now = time.monotonic()
        with self._lock:
            tokens, since = self._buckets.get(sender, (burst, now))
            tokens = min(burst, tokens + (now - since) * rate)
            wait = 0.0 if tokens > 1 - 1e-9 else (1 - tokens) / rate
            self._buckets[sender] = (tokens if wait else tokens - 1, now)
            if len(self._buckets) > self.MAX_SENDERS:  # a full bucket is the same as none
                self._buckets = {s: (t, at) for s, (t, at) in self._buckets.items() if t + (now - at) * rate < burst}
            if wait and now - self._warned > 10:  # a flood must not flood the log as well
                self._warned = now
                log.warning("%s sends more than %s events per second; it is told to wait", sender, rate)
        return wait

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()


event_limiter = RateLimiter()


def limit_events(request: Request, _token: None = Depends(require_ingest_token)) -> None:
    """After the token check, so that strangers cannot use up a sender's share. Per address, so that a stolen token used
    elsewhere cannot either. 429 means not stored: the sender keeps the event and sends it again."""
    if settings.INGEST_RATE_PER_SECOND <= 0:
        return
    wait = event_limiter.wait_for(IPSFirewallCache.get_client_ip(request), settings.INGEST_RATE_PER_SECOND, settings.INGEST_BURST)
    if wait:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many events. Send this one again later.", {"Retry-After": str(ceil(wait))})
