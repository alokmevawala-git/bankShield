import re
from typing import Optional, Dict, Any
from app.models.telemetry import SecurityEvent

SQLI_PATTERNS = [
    r"(?i)(\bunion\b.*\bselect\b)",
    r"(?i)('\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+)",
    r"(?i)('\s*(?:or|and)\s*[\w\d_]+\s*=\s*[\w\d_]+)",
    r"(?i)(--|#|/\*).*",
    r"(?i)(\bselect\b.*\bfrom\b)",
    r"(?i)(\bexec\b|\bdrop\b\s+table|\binsert\b\s+into|\bdelete\b\s+from)",
    r"(?i)(\bsleep\(\d+\)|\bbenchmark\(\d+,)"
]

COMPILED_PATTERNS = [re.compile(p) for p in SQLI_PATTERNS]

def evaluate_sql_injection(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Inspects URL resource path and metadata payload snippets for SQL injection signatures.
    """
    targets_to_inspect = [event.resource]

    if event.metadata_json and isinstance(event.metadata_json, dict):
        for v in event.metadata_json.values():
            if isinstance(v, str):
                targets_to_inspect.append(v)

    matched_pattern = None
    matched_text = ""

    for target in targets_to_inspect:
        for pattern in COMPILED_PATTERNS:
            match = pattern.search(target)
            if match:
                matched_pattern = pattern.pattern
                matched_text = match.group(0)[:40]
                break
        if matched_pattern:
            break

    if matched_pattern or event.event_type == "sql_syntax_anomaly":
        return {
            "rule_name": "SQL_INJECTION_INDICATOR",
            "severity": "high",
            "confidence_score": 0.90,
            "description": f"SQL injection signature matched: '{matched_text or 'syntax anomaly'}' in target parameter from IP {event.source_ip}."
        }
    return None

