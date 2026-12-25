#!/bin/bash
set -e

echo "[*] Checking PostgreSQL service in WSL..."
sudo systemctl start postgresql

echo "[*] Activating Python virtual environment..."
cd /home/alok/Project/backend
source .venv/bin/activate

echo "[*] Starting FastAPI Backend on http://0.0.0.0:8000..."
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

