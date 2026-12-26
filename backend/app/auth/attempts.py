"""Slows down guessing. An attempt is counted before it is checked, so parallel guesses cannot slip through."""
import threading
import time
from math import ceil
from typing import Dict, Hashable, List


class AttemptLimiter:
    """At most `limit` failed attempts per key within `window` seconds. In memory, for one server process."""
    MAX_KEYS = 10_000

    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self._attempts: Dict[Hashable, List[float]] = {}
        self._lock = threading.Lock()

    def begin(self, key: Hashable) -> int:
        """0: go ahead (and the attempt is counted). Otherwise the seconds to wait."""
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._attempts.get(key, ()) if t > now - self.window]
            if len(recent) >= self.limit:
                return max(1, ceil(recent[0] + self.window - now))
            self._attempts[key] = recent + [now]
            if len(self._attempts) > self.MAX_KEYS:
                self._attempts = {k: v for k, v in self._attempts.items() if v[-1] > now - self.window}
        return 0

    def succeeded(self, key: Hashable) -> None:
        with self._lock:
            self._attempts.pop(key, None)

    def undo(self, key: Hashable) -> None:
        """This attempt was not a failure; earlier ones still count."""
        with self._lock:
            if self._attempts.get(key):
                self._attempts[key].pop()
                if not self._attempts[key]:
                    del self._attempts[key]

    def clear(self) -> None:
        with self._lock:
            self._attempts.clear()


WINDOW = 300
# Per user and address, so that a stranger cannot lock an analyst out by guessing from elsewhere.
passwords_per_user = AttemptLimiter(5, WINDOW)
passwords_per_address = AttemptLimiter(30, WINDOW)  # many users from one address
# Per user, whatever the address: only someone who has the password gets here, and a million codes are few for a botnet.
codes = AttemptLimiter(5, WINDOW)
ALL = (passwords_per_user, passwords_per_address, codes)
