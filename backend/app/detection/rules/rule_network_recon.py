import re
from datetime import timedelta
from typing import Optional, Dict, Any
from app.detection.normalizer import inspection_views
from app.models.telemetry import SecurityEvent

SCANNER_SIGNATURES = [
    r"(?i)(nmap|sqlmap|nikto|dirbuster|gobuster|wpscan|masscan|zgrab|acunetix|nessus)"
]

COMPILED_SCANNER_PATTERNS = [re.compile(p) for p in SCANNER_SIGNATURES]

def evaluate_network_recon(event: SecurityEvent, db=None) -> Optional[Dict[str, Any]]:
    """
    Detects aggressive automated scanners, directory fuzzers, and network reconnaissance.
    """
    # 1. Check User-Agent or metadata for scanner signatures
    if event.metadata_json and isinstance(event.metadata_json, dict):
        user_agent = str(event.metadata_json.get("user_agent", "") or event.metadata_json.get("User-Agent", ""))
        for view in inspection_views([user_agent]):
            match = next((m for m in (p.search(view) for p in COMPILED_SCANNER_PATTERNS) if m), None)
            if match:
                return {
                    "rule_name": "NETWORK_RECON_SCANNER",
                    "severity": "high",
                    "confidence_score": 0.95,
                    "description": (
                        f"Automated vulnerability/recon tool signature detected: '{match.group(0)}' "
                        f"probing '{event.resource}' from IP {event.source_ip}."
                    )
                }

    # 2. Check explicit event type flags
    if event.event_type in ("network_recon", "port_scan", "endpoint_fuzzing", "scanner_detected"):
        return {
            "rule_name": "NETWORK_RECON_ACTIVITY",
            "severity": "medium",
            "confidence_score": 0.85,
            "description": f"Reconnaissance / scanning telemetry flagged for source IP {event.source_ip}."
        }

    # 3. Check burst frequency of 404 / recon probes from same IP in short time window
    if db and event.source_ip:
        window_start = event.timestamp - timedelta(minutes=3)
        recent_probes = db.query(SecurityEvent).filter(
            SecurityEvent.source_ip == event.source_ip,
            SecurityEvent.timestamp >= window_start,
            SecurityEvent.timestamp <= event.timestamp,
            SecurityEvent.severity.in_(["info", "low", "medium"])
        ).count()

        if recent_probes >= 5 and any(term in (event.resource or "").lower() for term in [".env", ".git", "phpinfo", "actuator", "swagger", "wp-admin", "admin.php"]):
            return {
                "rule_name": "NETWORK_RECON_FUZZING",
                "severity": "medium",
                "confidence_score": 0.80,
                "description": (
                    f"Directory fuzzing / sensitive probe cluster ({recent_probes} hits in 3m) "
                    f"detected from IP {event.source_ip} targeting '{event.resource}'."
                )
            }

    return None

