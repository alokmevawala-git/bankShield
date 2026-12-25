#!/bin/bash
set -e

source "$(dirname "$0")/_common.sh"
cd "$ROOT"

if [ ! -d "frontend" ]; then
    echo "[*] Scaffolding React + Vite in frontend/..."
    npm create vite@latest frontend -- --template react
fi

cd frontend

echo "[*] Installing frontend dependencies..."
npm install
npm install axios lucide-react clsx tailwind-merge
npm install -D tailwindcss postcss autoprefixer

if [ ! -f "tailwind.config.js" ]; then
    echo "[*] Initializing Tailwind CSS..."
    npx tailwindcss init -p
fi

echo "[+] Frontend initialization complete!"

