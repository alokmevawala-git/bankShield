"""Six-digit codes from an authenticator app: TOTP (RFC 6238) with SHA-1, 30 seconds and 6 digits, which every app supports."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote, urlencode

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import settings

STEP_SECONDS = 30
DRIFT_STEPS = 1  # also accept the code before and after, because clocks differ
ISSUER = "BankShield"


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    start = digest[-1] & 15
    return f"{(int.from_bytes(digest[start:start + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def matching_step(secret: str, code: str, last_step: Optional[int], now: Optional[float] = None) -> Optional[int]:
    """The time step of a valid code, or None. Steps up to last_step were used already: nobody can use a code twice."""
    current = int((time.time() if now is None else now) // STEP_SECONDS)
    found = None
    for step in range(current - DRIFT_STEPS, current + DRIFT_STEPS + 1):
        if hmac.compare_digest(code_at(secret, step).encode(), code.encode()) and (last_step is None or step > last_step):
            found = step
    return found


def uri(secret: str, username: str) -> str:
    """What an authenticator app reads."""
    return f"otpauth://totp/{quote(ISSUER)}:{quote(username)}?" + urlencode({"secret": secret, "issuer": ISSUER})


def _cipher() -> Fernet:
    key = HKDF(algorithm=SHA256(), length=32, salt=None, info=b"bankshield totp secrets").derive(settings.SECRET_KEY.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt(secret: str) -> str:
    """The database alone must not be enough to make codes. The key comes from SECRET_KEY: after changing it, everyone enrols again."""
    return _cipher().encrypt(secret.encode()).decode()


def decrypt(stored: str) -> str:
    return _cipher().decrypt(stored.encode()).decode()
