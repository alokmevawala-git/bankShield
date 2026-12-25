#!/bin/bash
set -e
source "$(dirname "$0")/_common.sh"

echo "[*] Starting React + Vite frontend on http://${BIND_HOST:-127.0.0.1}:5173 ..."
cd "$ROOT/frontend"
npm run dev -- --host "${BIND_HOST:-127.0.0.1}"
