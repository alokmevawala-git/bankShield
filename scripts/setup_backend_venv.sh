#!/bin/bash
set -e

source "$(dirname "$0")/_common.sh"
cd "$ROOT/backend"

if [ ! -d ".venv" ]; then
    echo "[*] Creating Python virtual environment in backend/.venv..."
    python3 -m venv .venv
fi

echo "[*] Activating .venv and upgrading pip..."
source .venv/bin/activate
pip install --upgrade pip setuptools wheel

echo "[*] Installing backend dependencies from requirements.txt..."
pip install -r requirements.txt

echo "[*] Verifying critical imports in .venv..."
python -c "import fastapi, uvicorn, sqlalchemy, psycopg2, jose, passlib, pydantic, pydantic_settings; print('ALL PYTHON IMPORTS SUCCESSFUL!')"

