"""Refuses the addresses that BankShield has blocked. Off by default (DEMOBANK_BLOCKLIST).

The bank must never wait for BankShield: a thread fetches the list every few seconds, and requests only look into
memory. If BankShield is down, the last list stays in force and everyone else gets through (docs/12-failure-policy.md).
"""
import ipaddress
import logging
import threading
from datetime import datetime, timezone

import httpx

log = logging.getLogger("demobank.blocklist")


def _key(text):
    """One spelling per address, so ::ffff:1.2.3.4 cannot pass a block on 1.2.3.4."""
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return text
    return str(getattr(address, "ipv4_mapped", None) or address)


def _read(answer):
    """Address -> end of the block (None: no end). Raises on anything unexpected, and then the old list stays."""
    if answer.status_code != 200:
        raise ValueError(f"HTTP {answer.status_code}")
    blocks = {}
    for entry in answer.json():
        end = entry["expires_at"]
        if end is not None:
            end = datetime.fromisoformat(end)
            if end.tzinfo is None:
                raise ValueError("end of a block without a time zone")
        blocks[_key(entry["ip_address"])] = end
    return blocks


class BlockList:
    def __init__(self, url, token="", every_s=5.0, transport=None):
        self.url = url
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._every_s = every_s
        self._transport = transport
        self._blocks = {}  # replaced as a whole, never changed, so requests need no lock
        self._updated = None
        self._failing = False
        self._stop = threading.Event()
        self._thread = None

    def is_blocked(self, address):
        key = _key(address)
        blocks = self._blocks
        return key in blocks and _active(blocks[key])

    def stats(self):
        """Shown by /health, which anyone can read: numbers only, no addresses."""
        return {"on": True, "current": self._updated is not None and not self._failing,
                "updated": self._updated.isoformat() if self._updated else None,
                "blocked": sum(_active(end) for end in self._blocks.values())}

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="block-list", daemon=True)
        self._thread.start()

    def stop(self, timeout=5.0):
        self._stop.set()
        self._thread.join(timeout)

    def _run(self):
        # trust_env=False: the token must go straight to BankShield, never through a proxy
        with httpx.Client(timeout=5.0, trust_env=False, transport=self._transport, headers=self._headers) as client:
            while True:
                self._refresh(client)
                if self._stop.wait(self._every_s):
                    return

    def _refresh(self, client):
        try:
            blocks = _read(client.get(self.url))
        except Exception as e:  # whatever happens, this thread must go on
            if not self._failing:
                log.warning("No block list from BankShield at %s, the last one stays in force (%s blocked): %s",
                            self.url, len(self._blocks), str(e) if isinstance(e, ValueError) else type(e).__name__)
            self._failing = True
            return
        if self._failing:
            log.warning("The block list is up to date again (%s blocked)", len(blocks))
        self._blocks, self._updated, self._failing = blocks, datetime.now(timezone.utc), False


def _active(end):
    return end is None or end > datetime.now(timezone.utc)
