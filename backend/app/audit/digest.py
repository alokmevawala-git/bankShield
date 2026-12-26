"""Signed digests: one line per audit commit in a file outside the database.

A line says "this application wrote rows `first` to `last`, and row `last` has this hash". Someone who can only write to
the database can rebuild the chain, but cannot sign the result.
"""
import json
import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.core.config import settings

FOLDER = Path(__file__).resolve().parents[3] / "audit-digests"


@dataclass(frozen=True)
class Digest:
    first: int
    last: int
    hash: str
    kind: str  # write: signed at commit. start: the rows found at the upgrade. accepted: signed later, by hand
    time: str

    def signed_text(self) -> bytes:
        return json.dumps(["bankshield-audit-1", self.first, self.last, self.hash, self.kind, self.time]).encode("ascii")


@contextmanager
def _exclusive(handle):
    """One process at a time (the running server and the tests, for example). Appending is not atomic on Windows."""
    if os.name == "nt":
        import msvcrt
        far = 1 << 30  # locks a byte far behind the end, so readers are not blocked
        while True:
            handle.seek(far)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                time.sleep(0.001)
        try:
            yield
        finally:
            handle.seek(far)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


class DigestFile:
    """Give it to create_engine(execution_options={"audit_digests": ...}); audit rows written there are then signed."""

    def __init__(self, path: Path, private_key: str = "", public_key: str = ""):
        self.path = Path(path)
        self._private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key)) if private_key else None
        self._public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)) if public_key else \
            self._private.public_key() if self._private else None
        self._lock = threading.Lock()

    @property
    def can_sign(self) -> bool:
        return self._private is not None

    @property
    def public_key(self) -> Optional[str]:
        return self._public.public_bytes_raw().hex() if self._public else None

    def sign(self, first: int, last: int, row_hash: str, kind: str = "write") -> None:
        if not self._private:
            return
        digest = Digest(first, last, row_hash, kind, datetime.now(timezone.utc).isoformat(timespec="seconds"))
        line = json.dumps({**digest.__dict__, "signature": self._private.sign(digest.signed_text()).hex()}) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "ab", buffering=0) as f, _exclusive(f):
                f.write(line.encode("ascii"))

    def read(self) -> Tuple[List[Digest], Optional[int]]:
        """(digests with a valid signature, number of the first line that is not valid or None)."""
        digests, bad = [], None
        if self._public and self.path.exists():
            # Only whole lines: another process may be writing the last one.
            for number, line in enumerate(self.path.read_bytes().split(b"\n")[:-1], 1):
                try:
                    fields = json.loads(line)
                    signature = bytes.fromhex(fields.pop("signature"))
                    digest = Digest(**fields)
                    self._public.verify(signature, digest.signed_text())
                    digests.append(digest)
                except (ValueError, TypeError, KeyError, AttributeError, InvalidSignature):
                    bad = bad or number
        return digests, bad


def digest_file_from_settings() -> DigestFile:
    # One file per database, named after its address: a second database must not write into the file of the first.
    # Both spellings of this computer mean the same file, or the log would look broken after changing one to the other.
    server = "localhost" if settings.POSTGRES_SERVER == "127.0.0.1" else settings.POSTGRES_SERVER
    name = re.sub(r"[^A-Za-z0-9.-]", "_", f"{server}-{settings.POSTGRES_PORT}-{settings.POSTGRES_DB}")
    return DigestFile(Path(settings.AUDIT_DIGEST_FILE or FOLDER / f"{name}.jsonl"), settings.AUDIT_SIGNING_KEY)


def digest_file_of(bind) -> Optional[DigestFile]:
    """The digest file of an engine or connection. None: rows are chained but not signed (the lab)."""
    return bind.get_execution_options().get("audit_digests")
