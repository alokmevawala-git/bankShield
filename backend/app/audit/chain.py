"""The hash of one audit row. It covers every column and the hash of the row before it."""
import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64  # "previous hash" of the first row
CHAIN_STARTED = "AUDIT_CHAIN_STARTED"  # written by migration 0004; older rows are protected only from this row on


def as_utc(moment: datetime) -> datetime:
    """SQLite returns times without a zone. All stored times are UTC."""
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def plain_json(value):
    """The value as the database will return it: tuples become lists, keys become text."""
    return json.loads(json.dumps(value))


def row_hash(prev_hash, row) -> str:
    """row: anything with the columns of audit_logs as attributes. Changing this format breaks every existing log
    (migration 0004 uses it too), so a new format needs a new version number and must keep reading the old one."""
    fields = [1, prev_hash, row.id, as_utc(row.timestamp).isoformat(timespec="microseconds"), row.actor_username, row.action,
              row.resource, row.result, row.ip_address, row.details]
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
