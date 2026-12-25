#!/bin/bash
set -e
source "$(dirname "$0")/_common.sh"

echo "=========================================================="
echo " Starting BankShield Security Platform (Linux)"
echo "=========================================================="

sudo systemctl start postgresql

"$ROOT/scripts/start_backend.sh" &
BACKEND_PID=$!
"$ROOT/scripts/start_frontend.sh" &
FRONTEND_PID=$!

trap "echo '[*] Shutting down services...'; kill $BACKEND_PID $FRONTEND_PID; exit 0" SIGINT SIGTERM

echo "[+] Backend:  http://localhost:8000 (Swagger: /api/v1/docs)"
echo "[+] Frontend: http://localhost:5173"
echo "[*] Press Ctrl+C to stop all services."
wait
