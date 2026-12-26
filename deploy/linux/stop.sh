#!/usr/bin/env bash
# Stop the services that start.sh launched (by PID file), including their child processes.
#   bash deploy/linux/stop.sh         stop backend, demo bank and frontend
#   bash deploy/linux/stop.sh --all   also stop the private PostgreSQL cluster
set -uo pipefail
# shellcheck source=deploy/linux/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

for name in frontend demobank backend; do
    f="$ROOT/run/$name.pid"
    [ -f "$f" ] || continue
    pid="$(cat "$f")"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        # Negative PID = the whole process group (setsid made the pid its leader).
        kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
        echo "[*] Stopped $name (pid $pid)"
    fi
    rm -f "$f"
done

if [ "${1:-}" = "--all" ]; then
    pg_locate && pg_stop
fi
