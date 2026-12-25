import re
from typing import Optional, Dict, Any
from app.models.telemetry import SecurityEvent

CMD_INJECTION_PATTERNS = [
    r"(?i)(;\s*(?:cat|ls|whoami|id|uname|nc|bash|sh|curl|wget|chmod|chown)\b)",
    r"(?i)(\|\s*(?:cat|ls|whoami|id|uname|nc|bash|sh|curl|wget)\b)",
    r"(?i)(&{1,2}\s*(?:cat|ls|whoami|id|uname|nc|bash|sh|curl|wget)\b)",
    r"(?i)(\$\((?:cat|ls|whoami|id|uname|nc|bash|sh|curl|wget)[^\)]*\))",
    r"(?i)(`\s*(?:cat|ls|whoami|id|uname|nc|bash|sh|curl|wget)[^`]*`)",
    r"(?i)(\/bin\/(?:sh|bash|zsh|dash))",
    r"(?i)(python\d?\s+-c\s+[\'\"]\s*import\s+(?:socket|pty|subprocess|os))",
    r"(?i)(bash\s+-i\s+>&|\/dev\/tcp\/\d+)",
]

COMPILED_CMD_PATTERNS = [re.compile(p) for p in CMD_INJECTION_PATTERNS]

def evaluate_command_injection(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Inspects URL resource path, queries, and payload parameters for Remote Code Execution (RCE)
    and OS command injection metacharacters.
    """
    targets_to_inspect = [event.resource or ""]

    if event.metadata_json and isinstance(event.metadata_json, dict):
        for v in event.metadata_json.values():
            if isinstance(v, str):
                targets_to_inspect.append(v)

    matched_pattern = None
    matched_text = ""

    for target in targets_to_inspect:
        for pattern in COMPILED_CMD_PATTERNS:
            match = pattern.search(target)
            if match:
                matched_pattern = pattern.pattern
                matched_text = match.group(0)[:50]
                break
        if matched_pattern:
            break

    if matched_pattern or event.event_type in ("command_injection", "rce_attempt", "shell_execution"):
        return {
            "rule_name": "COMMAND_INJECTION_EXPLOIT",
            "severity": "critical",
            "confidence_score": 0.95,
            "description": (
                f"Malicious OS shell execution attempt matched: '{matched_text or event.event_type}' "
                f"targeting resource '{event.resource}' from IP {event.source_ip}."
            )
        }

    return None

