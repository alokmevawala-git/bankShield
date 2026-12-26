"""Create the service token that event senders need, and share it with the demo bank.

    python scripts/ingest_token.py            keep the current token, or create one
    python scripts/ingest_token.py --rotate   replace it (restart BankShield and the demo bank afterwards)

backend/.env holds the token. demobank/.env gets a copy if that file exists. The token itself is never printed.
"""
import argparse
import os
import re
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = "INGEST_TOKEN"


def _read(path, key):
    m = re.search(rf"^{key}=[\"']?([^\"'\r\n]*)", path.read_text(encoding="utf-8"), re.M) if path.exists() else None
    return m.group(1).strip() if m else ""


def _write(path, key, value):
    text = path.read_text(encoding="utf-8")
    text, n = re.subn(rf"^{key}=.*$", f"{key}={value}", text, flags=re.M)
    if not n:
        text += ("" if not text or text.endswith("\n") else "\n") + f"{key}={value}\n"
    path.write_text(text, encoding="utf-8")


def ingest_headers(root=ROOT):
    """Authorization header for POST /api/v1/events. The INGEST_TOKEN environment variable wins over backend/.env."""
    token = os.environ.get(KEY) or _read(root / "backend" / ".env", KEY)
    if not token:
        raise RuntimeError("No ingestion token. Create one with: python scripts/ingest_token.py")
    return {"Authorization": f"Bearer {token}"}


def ensure(root=ROOT, rotate=False):
    """Returns the messages to show."""
    backend, bank = root / "backend" / ".env", root / "demobank" / ".env"
    if not backend.exists():
        raise SystemExit("backend/.env is missing. Run the setup script first.")
    token, messages = _read(backend, KEY), []
    if not token or rotate:
        token = secrets.token_hex(32)
        _write(backend, KEY, token)
        messages.append("Created a new ingestion token in backend/.env")
    if bank.exists() and _read(bank, f"DEMOBANK_{KEY}") != token:
        _write(bank, f"DEMOBANK_{KEY}", token)
        messages.append("Copied the ingestion token to demobank/.env")
    return messages or ["Ingestion token already set"]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rotate", action="store_true", help="replace the current token")
    for message in ensure(rotate=ap.parse_args().rotate):
        print(f"[+] {message}")
