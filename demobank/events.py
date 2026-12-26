"""Turns every request into a BankShield security event and sends it in the background.

The bank must never slow down or fail because of BankShield: requests only put an event on a queue, and one worker
thread sends the queue in order. Events describe what a normal application log would know. They never say whether a
request was an attack, and they never contain passwords, reset tokens or session tokens.
"""
import logging
import queue
import threading
from datetime import datetime, timezone
from urllib.parse import parse_qsl

import httpx
from fastapi.responses import JSONResponse

log = logging.getLogger("demobank.events")

LOGIN = "/api/v1/auth/login"
RESET = "/api/v1/auth/password-reset/"
TRANSFER = "/api/v1/banking/transfer"
ADMIN = "/api/v1/admin/"
MAX_RESOURCE = 255  # column size in BankShield
# A request that is larger could not be reported in full, and an attack could hide in the part that is left out. The bank
# refuses it, as web servers do. With these limits an event always stays under BankShield's 64 KB.
MAX_REQUEST = 8192  # path, query and user agent together, in bytes
MAX_PARAMETERS = 100
KEEP = 500  # characters kept from each end of a refused query
SECRET_WORDS = ("password", "token", "secret")


def _clean(text):
    """PostgreSQL cannot store NUL, and lone surrogates cannot be sent. An attacker must not lose us an event with either."""
    return text.replace("\x00", "\\x00").encode("utf-8", "replace").decode("utf-8")


def classify(method, path, status, role, blocked=False):
    """Returns (event_type, severity), using the same names as the event-level lab where one exists."""
    if blocked:  # refused for its address, not for missing rights: a blocked customer must not collect new alerts for that
        return "web_request", "low"
    ok = status < 400
    if method == "POST" and path == LOGIN and status in (200, 401, 429):
        return ("login_success", "info") if ok else ("login_failed", "medium")
    if path.startswith(ADMIN) and status in (401, 403):
        return "unauthorized_access_attempt", "high"
    if method == "POST" and path == TRANSFER:
        return ("funds_transferred", "info") if ok else ("transfer_refused", "low")
    if method == "POST" and path.startswith(RESET):
        if not ok:
            return "password_reset_failed", "low"
        return ("password_changed" if path.endswith("confirm") else "password_reset_requested"), "info"
    if method == "GET" and ok and role == "admin":  # staff reading customer records
        return "data_access", "low"
    if method == "POST" and path == LOGIN and status >= 500:  # nobody is logged in, and the name is only what someone typed
        return "login_failed", "medium"
    if status >= 500:
        return "web_request", "medium"
    return "web_request", "info" if ok else "low"


def too_large(request):
    query = request.scope["query_string"]
    size = len(request.scope.get("raw_path") or request.scope["path"].encode()) + len(query) + len(request.headers.get("user-agent", ""))
    return size > MAX_REQUEST or query.count(b"&") >= MAX_PARAMETERS


def build_event(request, status, blocked=False):
    path = _clean(request.scope["path"])
    details = getattr(request.state, "event", {})  # set by the endpoints: username, role, transfer fields
    event_type, severity = classify(request.method, path, status, details.get("role"), blocked)
    metadata = {"app": "demobank", "method": request.method, "status": status,
                "user_agent": _clean(request.headers.get("user-agent", ""))}
    if blocked:
        metadata["blocked_address"] = True
    query = request.scope["query_string"].decode("latin-1")
    if too_large(request):
        metadata.update(request_too_large=True, query_bytes=len(query), user_agent=metadata["user_agent"][:KEEP])
        path = path[:MAX_RESOURCE]
        if not any(w in query.lower() for w in SECRET_WORDS):
            metadata.update(query_start=_clean(query[:KEEP]), query_end=_clean(query[-KEEP:]))
        query = ""
    if len(path) > MAX_RESOURCE:
        metadata["full_path"] = path  # nothing can hide behind a long path
    # One string per parameter: the rules skip lists, and the prefix stops ?user_agent=... from replacing real fields
    for name, value in parse_qsl(query, keep_blank_values=True):
        key = base = f"param.{_clean(name)}"
        n = 2
        while key in metadata:
            key, n = f"{base}.{n}", n + 1
        metadata[key] = "[REDACTED]" if any(w in name.lower() for w in SECRET_WORDS) else _clean(value)
    metadata.update(details.get("metadata", {}))
    username = details.get("username")
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "api" if path in (TRANSFER,) or path.startswith(ADMIN) else "web",
        "event_type": event_type,
        "username": _clean(username)[:50] if username else None,
        "source_ip": request.client.host if request.client else "unknown",  # the real peer; X-Forwarded-For is not trusted
        "resource": path[:MAX_RESOURCE],
        "severity": severity,
        "metadata": metadata,
    }


class EventSender:
    """Sends events one at a time, in order. While BankShield is unreachable, or says "not now"
    (503: its database is down, 429: too many events), they wait in the queue; when the queue is full, new ones are dropped and counted."""

    def __init__(self, url, token="", max_queue=10000, retry_s=1.0, transport=None):
        self.url = url
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.sent = self.failed = self.dropped = 0
        self._retry_s = retry_s
        self._transport = transport
        self._queue = queue.Queue(max_queue)
        self._stop = threading.Event()
        self._thread = None

    def put(self, event):
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            self.dropped += 1

    def stats(self):
        return {"sent": self.sent, "failed": self.failed, "dropped": self.dropped, "waiting": self._queue.unfinished_tasks}

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="event-sender", daemon=True)
        self._thread.start()

    def stop(self, timeout=5.0):
        """Send what is waiting, for at most `timeout` seconds."""
        self._stop.set()
        self._thread.join(timeout)

    def _run(self):
        # trust_env=False: events must go straight to BankShield, never through a proxy
        with httpx.Client(timeout=10.0, trust_env=False, transport=self._transport, headers=self._headers) as client:
            while True:
                try:
                    event = self._queue.get(timeout=0.1)
                except queue.Empty:
                    if self._stop.is_set():
                        return
                    continue
                try:
                    delivered = self._deliver(client, event)
                finally:
                    self._queue.task_done()
                if not delivered:
                    return

    def _deliver(self, client, event):
        """Returns False only when stopping while BankShield is unreachable."""
        warned = False
        while True:
            try:
                r = client.post(self.url, json=event)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                r = None
            except Exception as e:  # for example a read timeout: it may have arrived, so do not send it twice
                self.failed += 1
                log.warning("Event not confirmed: %s", type(e).__name__)
                return True
            if r is None or r.status_code in (429, 503):  # certainly not stored, so sending again cannot duplicate it
                if not warned:
                    log.warning("BankShield is %s at %s, events are waiting", "unreachable" if r is None else f"not ready (HTTP {r.status_code})", self.url)
                    warned = True
                if self._stop.wait(self._retry_s):
                    self.failed += 1
                    return False
                continue
            if r.status_code == 201:
                self.sent += 1
            else:
                self.failed += 1
                hint = ""
                if "SECURITY_QUARANTINE" in r.text:
                    hint = " (this bank's own address is quarantined)"
                elif r.status_code == 401:
                    hint = " (wrong or missing token: run scripts/ingest_token.py, then restart both)"
                log.warning("BankShield refused an event: HTTP %s%s", r.status_code, hint)
            return True


def install(app, sender):
    app.state.sender = sender

    def is_blocked(request):
        """By the address that connected, the same one that the events report. X-Forwarded-For is not trusted."""
        return bool(app.state.blocklist and request.client and request.scope["path"] != "/health"
                    and app.state.blocklist.is_blocked(request.client.host))

    @app.middleware("http")
    async def record(request, call_next):
        status = 500  # stays 500 if the endpoint raises
        blocked = is_blocked(request)
        try:
            if blocked:
                response = JSONResponse({"detail": "Forbidden"}, 403)
            elif too_large(request):
                response = JSONResponse({"detail": "Request too large"}, 414)
            else:
                response = await call_next(request)
            status = response.status_code
            return response
        finally:
            if request.scope["path"] != "/health":
                try:
                    # Built and queued here on the event loop, so queue order and timestamps always agree
                    app.state.sender.put(build_event(request, status, blocked))
                except Exception:
                    log.exception("Could not record an event")
