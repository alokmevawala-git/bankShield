#!/usr/bin/env bash
# Start BankShield (:8000), the demo bank (:8100) and the frontend (:5173) in the background.
# Logs and PID files go to ./run/.  Stop them with deploy/linux/stop.sh
#
#   bash deploy/linux/start.sh
#
# Binds 127.0.0.1 by default. In the VM, set BIND_HOST to the host-only adapter address:
#   BIND_HOST=192.168.56.10 bash deploy/linux/start.sh
# The demo bank is VULNERABLE by default; set DEMOBANK_HARDENED=true for the "after" comparison.
set -euo pipefail
# shellcheck source=deploy/linux/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
cd "$ROOT"

if [ ! -x "$VENV_PY" ]; then
    echo "[!] backend/.venv is missing. Run:  bash deploy/linux/setup.sh" >&2
    exit 1
fi

# A second start would write over the PID files, and stop.sh could no longer stop the first one.
for name in backend demobank frontend; do
    f="$ROOT/run/$name.pid"
    # A service is the leader of its own process group. After a reboot the number may belong to another program.
    if [ -s "$f" ] && kill -0 -- "-$(cat "$f")" 2>/dev/null; then
        echo "[!] BankShield already runs ($name). Stop it first with:  bash deploy/linux/stop.sh" >&2
        exit 1
    fi
done

pg_locate
pg_start   # make sure the private cluster is up

mkdir -p "$ROOT/run"
BIND_HOST="${BIND_HOST:-127.0.0.1}"
DEMOBANK_HARDENED="${DEMOBANK_HARDENED:-false}"

# Each service runs in its own session (setsid) so stop.sh can kill the whole process
# group, including the child the frontend dev server spawns.
start_service() { # name  command...
    local name="$1"; shift
    setsid "$@" >"$ROOT/run/$name.log" 2>&1 &
    echo $! > "$ROOT/run/$name.pid"
}

# Rules that group alerts into incidents: version 2, unless the environment or backend/.env chooses another one.
# Tests and experiments do not use this script and stay with version 1, the version of the stored results.
rules=()
if [ -z "${CORRELATION_VERSION:-}" ] && ! grep -qE '^[[:space:]]*CORRELATION_VERSION[[:space:]]*=' "$ROOT/backend/.env" 2>/dev/null; then
    rules=(CORRELATION_VERSION=2)
fi

start_service backend \
    env "${rules[@]}" bash -c "cd '$ROOT/backend' && exec '$VENV_PY' -m uvicorn app.main:app --host '$BIND_HOST' --port 8000"

start_service demobank \
    env DEMOBANK_LISTEN_HOST="$BIND_HOST" DEMOBANK_HARDENED="$DEMOBANK_HARDENED" "$VENV_PY" -m demobank

start_service frontend \
    bash -c "cd '$ROOT/frontend' && exec npm run dev -- --host '$BIND_HOST'"

mode="VULNERABLE"; [ "$DEMOBANK_HARDENED" = true ] && mode="HARDENED"
echo "[+] BankShield  http://${BIND_HOST}:8000  (Swagger /api/v1/docs, health /health)"
echo "[+] Demo bank   http://${BIND_HOST}:8100/health  (mode: $mode)"
echo "[+] Frontend    http://${BIND_HOST}:5173"
echo "[*] Logs in ./run/.  Stop with:  bash deploy/linux/stop.sh"
