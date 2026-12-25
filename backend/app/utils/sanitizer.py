from typing import Any

SENSITIVE_KEYS = {"password", "passwd", "secret", "token", "access_token", "authorization", "api_key", "pin", "cvv"}

def sanitize_payload(data: Any) -> Any:
    """
    Recursively redacts sensitive credential fields from dictionaries or lists
    before writing to audit logs or database JSON columns.
    """
    if isinstance(data, dict):
        cleaned = {}
        for k, v in data.items():
            if any(s in k.lower() for s in SENSITIVE_KEYS):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = sanitize_payload(v)
        return cleaned
    elif isinstance(data, list):
        return [sanitize_payload(item) for item in data]
    return data

