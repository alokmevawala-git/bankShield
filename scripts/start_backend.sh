#!/bin/bash
set -e
source "$(dirname "$0")/_common.sh"

echo "[*] Checking PostgreSQL service..."
sudo systemctl start postgresql

cd "$ROOT/backend"
source .venv/bin/activate

# 127.0.0.1 only. Set BIND_HOST to the VM host-only adapter address if needed.
echo "[*] Starting FastAPI backend on http://${BIND_HOST:-127.0.0.1}:8000 ..."
uvicorn app.main:app --host "${BIND_HOST:-127.0.0.1}" --port 8000 --reload
