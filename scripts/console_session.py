"""Lets the simulations read their results. They run on the server and cannot type a code, so they sign a short login with the
server's own key. Whoever can read backend/.env can do that anyway."""
import os
import time

from jose import jwt

from ingest_token import ROOT, _read


def analyst_headers():
    key = os.environ.get("SECRET_KEY") or _read(ROOT / "backend" / ".env", "SECRET_KEY")
    if not key:
        raise RuntimeError("No login key. Create one with: python scripts/mfa.py key")
    token = jwt.encode({"sub": "analyst", "role": "analyst", "typ": "access", "exp": int(time.time()) + 300}, key, algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}
