"""HTTP client for live attacks on the demo bank, with a hard safety preflight and ground-truth recording.

Every action is recorded as a labelled fact (campaign, step, MITRE tactic/technique, source IP, outcome) so the live
run can be compared with the event-level lab (step 2b.8). The client NEVER decides whether something was detected;
that is BankShield's job. It only records what the attacker did.
"""
import ipaddress
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx


class UnsafeTarget(RuntimeError):
    """Raised when the target is not a local/private demo bank. Attacks must never reach anything else."""


def _host_is_local(host):
    try:
        ip = ipaddress.ip_address("127.0.0.1" if host in ("localhost", "") else host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def assert_safe_target(base_url, probe):
    """Refuse any target that is not loopback/private AND does not identify itself as the demo bank.

    probe(path) -> (status, json_or_none). Kept injectable so tests need no socket.
    """
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not _host_is_local(parts.hostname or ""):
        raise UnsafeTarget(f"target {base_url!r} is not a loopback or private http(s) address; refusing to attack it")
    try:
        status, body = probe("/health")
    except Exception as e:
        raise UnsafeTarget(f"no /health on {base_url!r}: {e}. Only the demo bank is a valid target.")
    if status != 200 or not isinstance(body, dict) or body.get("service") != "demobank" or "vulnerable" not in str(body.get("warning", "")):
        raise UnsafeTarget(f"{base_url!r} did not identify itself as the vulnerable demo bank (/health said {body!r}); refusing.")
    return body


def usable_source_ips(candidates):
    """The subset of candidate source addresses this OS can actually bind outgoing sockets to."""
    ok = []
    for ip in candidates:
        try:
            s = socket.socket()
            s.bind((ip, 0))
            s.close()
            ok.append(ip)
        except OSError:
            pass
    return ok


class AttackClient:
    """Drives real HTTP requests at the demo bank from one or more source IPs, recording each as ground truth."""

    def __init__(self, base_url, source_ips=None, client_factory=None, timeout=10.0):
        self.base_url = base_url.rstrip("/")
        self.source_ips = list(source_ips) if source_ips else [None]
        # Real mode: bind the outgoing socket to this address, so the bank (and thus BankShield) sees it as the peer.
        # Tests pass a client_factory returning a Starlette TestClient instead (httpx's ASGI transport is async-only).
        factory = client_factory or (lambda base, ip: httpx.Client(
            base_url=base, transport=httpx.HTTPTransport(local_address=ip, retries=0), timeout=timeout))
        self._clients = {ip: factory(self.base_url, ip) for ip in self.source_ips}
        self.actions = []
        self._tokens = {}  # username -> bearer token

    # -- plumbing --
    def close(self):
        for c in self._clients.values():
            c.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def preflight(self):
        ip = self.source_ips[0]

        def probe(path):
            r = self._clients[ip].get(path)
            try:
                return r.status_code, r.json()
            except Exception:
                return r.status_code, None
        return assert_safe_target(self.base_url, probe)

    def _ip_label(self, source_ip):
        return source_ip if source_ip in self._clients else self.source_ips[0]

    def act(self, campaign, step, tactic, technique, method, path, *, source_ip=None, username=None,
            json=None, params=None, headers=None, auth_as=None, note=None):
        """Make one request and record it. auth_as: username whose bearer token to attach."""
        ip = self._ip_label(source_ip)
        hdrs = dict(headers or {})
        if auth_as and auth_as in self._tokens:
            hdrs["Authorization"] = f"Bearer {self._tokens[auth_as]}"
        ts = datetime.now(timezone.utc)
        try:
            r = self._clients[ip].request(method, path, json=json, params=params, headers=hdrs)
            status, body = r.status_code, _safe_json(r)
        except httpx.HTTPError as e:
            status, body = None, {"error": type(e).__name__}
        self.actions.append({
            "timestamp": ts.isoformat(), "campaign": campaign, "step": step, "tactic": tactic,
            "technique": technique, "malicious": True, "method": method, "path": path,
            "source_ip": ip, "username": username, "status": status, "note": note,
        })
        return status, body

    def login(self, campaign, step, tactic, technique, username, password, *, source_ip=None, store=True):
        status, body = self.act(campaign, step, tactic, technique, "POST", "/api/v1/auth/login",
                                 source_ip=source_ip, username=username, json={"username": username, "password": password})
        if status == 200 and store and isinstance(body, dict) and body.get("access_token"):
            self._tokens[username] = body["access_token"]
        return status, body


def _safe_json(response):
    try:
        return response.json()
    except Exception:
        return None
