"""Structuring and mule fan-in (P3.7).

A transfer of 10,000 or more raises TRANSACTION_ANOMALY_HIGH_VALUE, so a launderer splits the money. Two patterns:
- structuring: one sender makes several transfers just under the limit;
- mule fan-in: many senders pay one destination account.
"""
from datetime import timedelta
from typing import Any, Dict, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.detection.metadata import number
from app.detection.rules.transaction_anomaly import HIGH_VALUE_THRESHOLD
from app.models.telemetry import SecurityEvent

# Compared on development campaign C7 in lab/results/p3_thresholds.md. Campaign C4 is held out and was not used.
WINDOW_HOURS = 24
NEAR_LIMIT = 0.8 * HIGH_VALUE_THRESHOLD   # "just under the limit" starts here
MIN_TRANSFERS = 3                         # their total is then always at least 2.4 times the limit
MIN_SENDERS = 5
MIN_FAN_IN_AMOUNT = 1000.0                # leaves out bills and other small payments to one popular account
# Both rules can fire on an ordinary customer. 0.75 keeps the risk score under the auto-quarantine limit of 85.
CONFIDENCE = 0.75


def evaluate_structuring(event: SecurityEvent, db: Session) -> Optional[Dict[str, Any]]:
    if event.event_type != "funds_transferred":
        return None
    amount = number(event.metadata_json, "amount")
    if not 0 < amount < HIGH_VALUE_THRESHOLD:
        return None
    source, destination = (event.metadata_json.get(k) for k in ("source_account", "destination_account"))

    def transfers(condition):
        """(metadata, username) of the transfers in the window that match and are under the limit."""
        rows = db.query(SecurityEvent.metadata_json, SecurityEvent.username).filter(
            SecurityEvent.event_type == "funds_transferred",
            SecurityEvent.timestamp >= event.timestamp - timedelta(hours=WINDOW_HOURS),
            SecurityEvent.timestamp <= event.timestamp, condition)
        return [(m, u) for m, u in rows if 0 < number(m, "amount") < HIGH_VALUE_THRESHOLD]

    # The same user or the same account: neither several accounts nor several logins hide the pattern.
    same_sender = []
    if event.username:
        same_sender.append(SecurityEvent.username == event.username)
    if isinstance(source, str) and source:
        same_sender.append(SecurityEvent.metadata_json["source_account"].as_string() == source)
    if amount >= NEAR_LIMIT and same_sender:
        amounts = [a for a in (number(m, "amount") for m, _ in transfers(or_(*same_sender))) if a >= NEAR_LIMIT]
        if len(amounts) >= MIN_TRANSFERS:
            return {
                "rule_name": "STRUCTURING_SUSPECTED",
                "severity": "high",
                "confidence_score": CONFIDENCE,
                "description": f"{len(amounts)} transfers between {NEAR_LIMIT:,.0f} and {HIGH_VALUE_THRESHOLD:,.0f} from '{event.username or source}' within {WINDOW_HOURS}h, {sum(amounts):,.2f} in total."
            }

    if amount >= MIN_FAN_IN_AMOUNT and isinstance(destination, str) and destination and destination != source:
        senders, total = set(), 0.0
        for m, username in transfers(SecurityEvent.metadata_json["destination_account"].as_string() == destination):
            sender = m.get("source_account") or username
            if sender and sender != destination and number(m, "amount") >= MIN_FAN_IN_AMOUNT:
                senders.add(str(sender))
                total += number(m, "amount")
        if len(senders) >= MIN_SENDERS and total >= HIGH_VALUE_THRESHOLD:
            return {
                "rule_name": "MULE_FAN_IN_SUSPECTED",
                "severity": "high",
                "confidence_score": CONFIDENCE,
                "description": f"Account {destination} received {total:,.2f} from {len(senders)} different senders within {WINDOW_HOURS}h, every transfer under {HIGH_VALUE_THRESHOLD:,.0f}."
            }
    return None
