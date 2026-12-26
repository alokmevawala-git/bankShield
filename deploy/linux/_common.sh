# shellcheck shell=bash
# Shared helpers for the deploy/linux scripts. Source this file; do not run it.
# Everything is repo-relative (no hard-coded home dirs) and the private PostgreSQL
# cluster lives in .pgdata, listening on 127.0.0.1 only. No Docker, no admin rights.

# Repo root: deploy/linux/_common.sh -> ../.. is the checkout.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Private cluster: same layout and port as deploy/windows/pg-local.ps1.
PG_PORT="${PG_PORT:-5440}"
PG_DATA="$ROOT/.pgdata"
PG_PWFILE="$ROOT/.pgdata.superuser.pw"   # kept outside PG_DATA so initdb sees an empty dir
PG_CTL=""; INITDB=""; PSQL=""            # filled in by pg_locate

# The Linux virtual environment (NOT backend/.venv-win, which is the Windows one).
VENV_PY="$ROOT/backend/.venv/bin/python"

# Read a KEY=value (optionally quoted) from a dotenv file. Prints the value.
env_val() { # file key
    sed -n -E "s/^$2=\"?([^\"]*)\"?.*/\1/p" "$1" | head -n1
}

# Locate the PostgreSQL binaries: PATH first, then the Ubuntu package path.
pg_locate() {
    local bin=""
    if command -v pg_ctl >/dev/null 2>&1; then
        bin="$(dirname "$(command -v pg_ctl)")"
    else
        bin="$(printf '%s\n' /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n1)"
        [ -x "$bin/pg_ctl" ] || bin=""
    fi
    if [ -z "$bin" ]; then
        echo "[!] PostgreSQL not found. Install it with:  sudo apt-get install -y postgresql" >&2
        return 1
    fi
    PG_CTL="$bin/pg_ctl"; INITDB="$bin/initdb"; PSQL="$bin/psql"
}

pg_running() { "$PG_CTL" -D "$PG_DATA" status >/dev/null 2>&1; }

# Start the cluster if it is not already up. Idempotent.
pg_start() {
    if pg_running; then return 0; fi
    "$PG_CTL" -D "$PG_DATA" -l "$PG_DATA/server.log" -o "-p $PG_PORT" -w start >/dev/null
    echo "[+] PostgreSQL cluster running on 127.0.0.1:$PG_PORT"
}

pg_stop() {
    if pg_running; then
        "$PG_CTL" -D "$PG_DATA" -m fast stop >/dev/null
        echo "[*] PostgreSQL cluster stopped"
    fi
}

# Run SQL as the cluster superuser. The password comes from the git-ignored pw file.
psql_super() { # sql
    PGPASSWORD="$(tr -d '\r\n' < "$PG_PWFILE")" \
        "$PSQL" -h 127.0.0.1 -p "$PG_PORT" -U postgres -w -v ON_ERROR_STOP=1 -tAc "$1"
}
