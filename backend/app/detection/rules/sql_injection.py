import re
from typing import Optional, Dict, Any
from app.detection.normalizer import first_match, sql_views
from app.models.telemetry import SecurityEvent

SQLI_PATTERNS = [
    r"(?i)(\bunion\b.*\bselect\b)",
    r"(?i)('\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+)",
    r"(?i)('\s*(?:or|and)\s*[\w\d_]+\s*=\s*[\w\d_]+)",
    # A comment marker counts only where it cuts off a query: at the end of the text, or after a quote. Prose such as
    # "invoice #2024" or "price -- negotiable" has neither. Written so that long runs of dashes or spaces stay linear.
    # The first part leaves out one exact text: the privacy code of advertising services (IAB), such as "1---" or "1YN-".
    r"(?<!^1(?=---\Z))(?<!^1[YNyn](?=--\Z))(?<![\s\-+])[\s+]*--[\s\-+]*$",
    r"'[^']*#\s*$",
    r"['\"`][\s);]*(?:--|#|/\*)",
    r"(?i)\b(?:or|and|where)\s+[\w']+\s*=\s*[\w']+\s*(?:--|#)",
    # SELECT needs a comma-separated column list, so "select a seat from the list" does not match.
    # The counts are capped to bound backtracking.
    r"(?i)\bselect\b(?:\s+(?:all|distinct|top\s+\d+))?\s*[^\s,]{1,200}(?:\s+as\s+\w+)?"
    r"(?:\s*,\s*[^\s,]{1,200}(?:\s+as\s+\w+)?){0,50}\s+from\b",
    r"(?i)(\bexec\b|\bdrop\b\s+table)",
    r"(?i)\binsert\s+into\s+[\w.`\"\[\]]+\s*(?:\(|values\b|select\b)",
    r"(?i)(?:;\s*delete\s+from\b|\bdelete\s+from\s+\S+\s+where\b)",
    r"(?i)(\bsleep\(\d+\)|\bbenchmark\(\d+,)"
]

COMPILED_PATTERNS = [re.compile(p) for p in SQLI_PATTERNS]

def evaluate_sql_injection(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Inspects URL resource path and metadata payload snippets for SQL injection signatures.
    """
    match = first_match(event, COMPILED_PATTERNS, sql_views)
    matched_text = match.group(0)[:40] if match else ""

    if match or event.event_type == "sql_syntax_anomaly":
        return {
            "rule_name": "SQL_INJECTION_INDICATOR",
            "severity": "high",
            "confidence_score": 0.90,
            "description": f"SQL injection signature matched: '{matched_text or 'syntax anomaly'}' in target parameter from IP {event.source_ip}."
        }
    return None

