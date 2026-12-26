#!/usr/bin/env bash
# Reset the lab to a clean state: clear BankShield's events and IP blocks, then reseed both databases.
# Use this between live attack runs (snapshot the VM as well).
#   bash deploy/linux/reset.sh
set -euo pipefail
# shellcheck source=deploy/linux/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
cd "$ROOT"

if [ ! -x "$VENV_PY" ]; then
    echo "[!] backend/.venv is missing. Run:  bash deploy/linux/setup.sh" >&2
    exit 1
fi

pg_locate
pg_start

# Empty the event-derived tables (detections, incidents, risk scores, blocked_ips, security_events)
# and restart their ids. reset_live_db refuses any database that is not the local 'bankshield'.
echo "[*] Clearing BankShield events and IP blocks ..."
"$VENV_PY" -c "from lab.runner import reset_live_db; reset_live_db()"

# Make sure the baseline users and seed data are present after the truncate.
( cd "$ROOT/backend" && "$VENV_PY" seed.py )

# Reseed the demo bank from scratch (drops and recreates its own tables).
echo "[*] Reseeding the demo bank ..."
"$VENV_PY" -m demobank.seed --reset

echo "[+] Reset complete. BankShield events and IP blocks cleared; both databases reseeded."
