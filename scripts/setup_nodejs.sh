#!/bin/bash
set -e

echo "[*] Setting up NodeSource Node.js v22 repository..."
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -

echo "[*] Installing Node.js..."
sudo DEBIAN_FRONTEND=noninteractive apt install -y nodejs

echo "[*] Verifying Node and npm..."
node -v
npm -v

