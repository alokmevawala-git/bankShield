import re
from typing import Optional, Dict, Any
from app.models.telemetry import SecurityEvent

PATH_TRAVERSAL_PATTERNS = [
    r"(\.\./|\.\.\\)",
    r"(%2e%2e%2f|%2e%2e/|\.\.%2f|%2e%2e%5c)",
    r"(?i)(\.\.%252f|\.\.%c0%af)",
    r"(?i)(\/etc\/(?:passwd|shadow|hosts|issue|group))",
    r"(?i)(c:(?:\\|\/)(?:windows|boot\.ini|winnt|system32))",
    r"(?i)(\/proc\/(?:self|version|cmdline|environ))",
    r"(?i)(WEB-INF\/(?:web\.xml|classes))"
]

COMPILED_TRAVERSAL_PATTERNS = [re.compile(p) for p in PATH_TRAVERSAL_PATTERNS]

def evaluate_path_traversal(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Detects directory traversal sequences and unauthorized local file inclusion (LFI) attempts.
    """
    targets_to_inspect = [event.resource or ""]

    if event.metadata_json and isinstance(event.metadata_json, dict):
        for v in event.metadata_json.values():
            if isinstance(v, str):
                targets_to_inspect.append(v)

    matched_pattern = None
    matched_text = ""

    for target in targets_to_inspect:
        for pattern in COMPILED_TRAVERSAL_PATTERNS:
            match = pattern.search(target)
            if match:
                matched_pattern = pattern.pattern
                matched_text = match.group(0)[:50]
                break
        if matched_pattern:
            break

    if matched_pattern or event.event_type in ("path_traversal", "lfi_attempt", "directory_traversal"):
        return {
            "rule_name": "PATH_TRAVERSAL_INDICATOR",
            "severity": "high",
            "confidence_score": 0.90,
            "description": (
                f"Directory traversal / LFI attack pattern matched: '{matched_text or event.event_type}' "
                f"in target '{event.resource}' from IP {event.source_ip}."
            )
        }

    return None

