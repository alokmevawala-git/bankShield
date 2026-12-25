"""Simulated clock and time dilation. Events are timestamped, never slept on."""
import re
from datetime import datetime, timedelta, timezone

# Time-dilation factor applied to every offset and spacing inside a campaign.
# fast: a campaign spans minutes. normal: hours. low-and-slow: days.
PROFILES = {"fast": 1.0, "normal": 24.0, "low-and-slow": 720.0}

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_DUR = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd])\s*$")

# Default simulated start: Monday 2026-03-02 06:00 UTC, so daily patterns have a morning ramp-up.
DEFAULT_START = datetime(2026, 3, 2, 6, 0, 0, tzinfo=timezone.utc)


def parse_duration(value) -> float:
    """'30s', '5m', '2h', '1d' (or a bare number of seconds) -> seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    m = _DUR.match(str(value))
    if not m:
        raise ValueError(f"bad duration: {value!r} (use e.g. 30s, 5m, 2h, 1d)")
    return float(m.group(1)) * _UNITS[m.group(2)]


class SimClock:
    """Maps campaign-relative seconds to absolute simulated timestamps, with a speed profile."""

    def __init__(self, start: datetime = DEFAULT_START, profile: str = "fast"):
        if profile not in PROFILES:
            raise ValueError(f"unknown speed profile {profile!r}; choose from {sorted(PROFILES)}")
        self.start = start
        self.profile = profile
        self.factor = PROFILES[profile]

    def at(self, offset_seconds: float) -> datetime:
        return self.start + timedelta(seconds=offset_seconds * self.factor)

    def dilate(self, seconds: float) -> float:
        return seconds * self.factor
