#!/bin/bash
set -e

echo "=========================================================="
echo " Starting BankShield Security Platform (WSL Ubuntu Edition)"
echo "=========================================================="

sudo systemctl start postgresql

/home/alok/Project/scripts/start_backend.sh &
BACKEND_PID=$!

/home/alok/Project/scripts/start_frontend.sh &
FRONTEND_PID=$!

trap "echo '[*] Shutting down services...'; kill $BACKEND_PID $FRONTEND_PID; exit 0" SIGINT SIGTERM

echo "[+] Backend running at:  http://localhost:8000 (Swagger: /api/v1/docs)"
echo "[+] Frontend running at: http://localhost:5173"
echo "[*] Press Ctrl+C to terminate all services."

wait

