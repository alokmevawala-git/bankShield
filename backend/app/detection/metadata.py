"""Safe access to event metadata, which comes from other systems and can hold anything."""
from math import isfinite
from typing import Any


def number(metadata: Any, key: str) -> float:
    """The value as a positive number, or 0 if it is missing, not a number, negative or infinite."""
    value = metadata.get(key) if isinstance(metadata, dict) else None
    if isinstance(value, bool):
        return 0.0
    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return value if isfinite(value) and value > 0 else 0.0
