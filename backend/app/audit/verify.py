"""Checks the audit log: the hash of every row, its link to the row before, and the signed digests."""
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.chain import CHAIN_STARTED, GENESIS, as_utc, row_hash
from app.audit.digest import Digest, digest_file_of
from app.models.audit import AuditLog

RETRY_SECONDS = 0.2  # three times
INTACT, BROKEN, UNSIGNED = "intact", "broken", "unsigned"


@dataclass
class Report:
    status: str = INTACT
    message: str = ""
    checked_rows: int = 0
    last_row: Optional[int] = None
    break_row: Optional[int] = None    # the first row where something is wrong; None if the digest file itself is the problem
    break_reason: Optional[str] = None
    unsigned_rows: int = 0             # rows without a signature
    first_unsigned: Optional[int] = None
    accepted_rows: int = 0             # rows that were signed later, by hand
    protected_since: Optional[str] = None
    older_rows: int = 0                # rows from before the chain existed
    signatures: int = 0
    last_signed: Optional[str] = None
    unsigned: Dict[int, str] = field(default_factory=dict, repr=False)  # id -> hash, for accept()

    def broken(self, reason, message, row=None):
        self.status, self.break_reason, self.message, self.break_row = BROKEN, reason, message, row
        return self


def verify(db: Session) -> Report:
    report, file = Report(), digest_file_of(db.connection())
    # Read before the rows, so every row that is named here must still exist.
    digests, bad_line = file.read() if file else ([], None)
    signed, covered = _index(digests)
    report.signatures = len(digests)

    previous, columns = GENESIS, AuditLog.__table__.c
    for row in db.execute(select(*columns).order_by(columns.id).execution_options(yield_per=1000)):
        if row.prev_hash != previous:
            return report.broken("link", f"Row {row.id} does not follow the row before it. Rows were removed, added or moved here, "
                                 "or the row before it was changed.", row.id)
        if row_hash(previous, row) != row.hash:
            return report.broken("content", f"Row {row.id} was changed after it was written.", row.id)
        if signed.get(row.id, {row.hash}) != {row.hash}:
            return report.broken("signature", f"Row {row.id} is not the row that was signed. The log was rewritten here or before, "
                                 "and the hashes were calculated again.", row.id)
        if row.action == CHAIN_STARTED and report.protected_since is None:
            report.protected_since, report.older_rows = as_utc(row.timestamp).isoformat(), (row.details or {}).get("older_rows", 0)
        if not covered(row.id):
            report.unsigned[row.id] = row.hash
        previous, report.last_row = row.hash, row.id
        report.checked_rows += 1

    if signed and max(signed) > (report.last_row or 0):
        first = (report.last_row or 0) + 1
        return report.broken("cut_off", f"The newest rows are missing. Rows up to {max(signed)} were signed, but the log ends at row {first - 1}.", first)

    # Another request may have committed rows and not signed them yet.
    for _ in range(3):
        if not (digests and report.unsigned):
            break
        time.sleep(RETRY_SECONDS)
        digests, bad_line = file.read()
        signed, covered = _index(digests)
        for row_id, value in list(report.unsigned.items()):
            if signed.get(row_id, {value}) != {value}:
                return report.broken("signature", f"Row {row_id} is not the row that was signed.", row_id)
            if covered(row_id):
                del report.unsigned[row_id]

    if bad_line:
        return report.broken("digest_file", f"Line {bad_line} of the digest file is damaged or was not signed with this server's key.")
    report.signatures = len(digests)
    report.accepted_rows = sum(d.last - d.first + 1 for d in digests if d.kind == "accepted")
    if digests:
        report.last_signed = max(d.time for d in digests)
    report.unsigned_rows, report.first_unsigned = len(report.unsigned), min(report.unsigned, default=None)
    if not file or not file.public_key:
        report.status, report.message = UNSIGNED, "The chain fits together, but there is no signing key, so a rebuilt log would not be noticed."
    elif not digests:
        report.status, report.message = UNSIGNED, "The chain fits together, but there are no signatures to compare it with, so a rebuilt log would not be noticed."
    elif report.unsigned:
        report.status = UNSIGNED
        report.message = (f"{report.unsigned_rows} rows are not signed, starting with row {report.first_unsigned}. The server stopped or could not "
                          "write the digest file, or someone added them directly in the database.")
    else:
        report.message = f"All {report.checked_rows} rows are unchanged, in order and complete, and they match the signatures."
    return report


def _index(digests: List[Digest]):
    """({row id: signed hashes}, a function that says whether a row is inside a signed range; ask in rising order)."""
    signed: Dict[int, set] = {}
    for d in digests:
        signed.setdefault(d.last, set()).add(d.hash)
    ranges = sorted((d.first, d.last) for d in digests)
    position, end = 0, 0

    def covered(row_id):
        nonlocal position, end
        while position < len(ranges) and ranges[position][0] <= row_id:
            end = max(end, ranges[position][1])
            position += 1
        return row_id <= end
    return signed, covered


def accept(db: Session) -> Report:
    """Sign the unsigned rows as they are now. Only for a person who has looked at them (scripts/audit_log.py accept)."""
    report, file = verify(db), digest_file_of(db.connection())
    if report.status == BROKEN or not file or not file.can_sign:
        return report
    ids = sorted(report.unsigned)
    for i, row_id in enumerate(ids):
        # Ids can have gaps in rows from before the chain; the link check already covers those.
        if i + 1 == len(ids) or ids[i + 1] != row_id + 1:
            first = row_id
            while first - 1 in report.unsigned:
                first -= 1
            file.sign(first, row_id, report.unsigned[row_id], "accepted")
    return verify(db)
