#!/usr/bin/env bash
# BankShield + demo bank setup for Ubuntu Server 24.04 (no Docker). Run from anywhere:
#   bash deploy/linux/setup.sh
# Idempotent: safe to run again. It installs nothing silently; it names what is missing.
# Replaces the old scripts/setup_backend_venv.sh (which checked for passlib, not a dependency: issue I13).
set -euo pipefail
# shellcheck source=deploy/linux/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
cd "$ROOT"

# --- 1. Required tools (install hints only; nothing silent) ----------------------------
need() { # command  install-hint
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "[!] '$1' not found. Install it with:  $2" >&2
        return 1
    fi
}
ok=0
need python3 "sudo apt-get install -y python3 python3-venv" || ok=1
need node "curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt-get install -y nodejs" || ok=1
need npm "sudo apt-get install -y nodejs" || ok=1
pg_locate || ok=1   # PostgreSQL binaries (PATH or /usr/lib/postgresql/*/bin)
if [ "$ok" -ne 0 ]; then
    echo "[!] Install the tools above, then run this script again." >&2
    exit 1
fi

# --- 2. Python virtual environment (backend/.venv) -------------------------------------
if [ ! -x "$VENV_PY" ]; then
    echo "[*] Creating backend/.venv ..."
    python3 -m venv "$ROOT/backend/.venv"
fi
req="$ROOT/backend/requirements.txt"
[ -f "$ROOT/backend/requirements.lock" ] && req="$ROOT/backend/requirements.lock"
"$VENV_PY" -m pip install --upgrade pip >/dev/null
"$VENV_PY" -m pip install -r "$req"

# --- 3. backend/.env (demo values; a fresh SECRET_KEY on first creation) ---------------
if [ ! -f "$ROOT/backend/.env" ]; then
    cp "$ROOT/backend/.env.example" "$ROOT/backend/.env"
    secret="$("$VENV_PY" -c 'import secrets; print(secrets.token_hex(32))')"
    sed -i -E "s|^SECRET_KEY=.*|SECRET_KEY=\"$secret\"|" "$ROOT/backend/.env"
    echo "[*] Created backend/.env from .env.example (demo values, fresh SECRET_KEY)."
fi
# Point the backend at the private cluster.
sed -i -E "s|^POSTGRES_PORT=.*|POSTGRES_PORT=\"$PG_PORT\"|" "$ROOT/backend/.env"

# --- 4. Private PostgreSQL cluster in .pgdata (127.0.0.1 only, no admin rights) --------
if [ ! -f "$PG_DATA/PG_VERSION" ]; then
    [ -d "$PG_DATA" ] && rm -rf "$PG_DATA"
    super="$("$VENV_PY" -c 'import secrets; print(secrets.token_hex(24))')"
    printf '%s' "$super" > "$PG_PWFILE"
    chmod 600 "$PG_PWFILE"
    echo "[*] Running initdb in $PG_DATA ..."
    "$INITDB" -D "$PG_DATA" -U postgres --auth=scram-sha-256 --pwfile="$PG_PWFILE" -E UTF8 --locale=C >/dev/null
    # Debian's PostgreSQL defaults the socket dir to /var/run/postgresql (root-owned), which this
    # unprivileged cluster cannot write to; point it at the data dir so the server can start.
    printf "\nlisten_addresses = '127.0.0.1'\nport = %s\nunix_socket_directories = '%s'\n" \
        "$PG_PORT" "$PG_DATA" >> "$PG_DATA/postgresql.conf"
fi
pg_start

# --- 5. BankShield role and database (from backend/.env) -------------------------------
dbuser="$(env_val "$ROOT/backend/.env" POSTGRES_USER)"
dbname="$(env_val "$ROOT/backend/.env" POSTGRES_DB)"
dbpass="$(env_val "$ROOT/backend/.env" POSTGRES_PASSWORD)"
if ! psql_super "SELECT 1 FROM pg_roles WHERE rolname='$dbuser'" | grep -q 1; then
    psql_super "CREATE USER $dbuser WITH PASSWORD '$dbpass'" >/dev/null
    echo "[+] Created role $dbuser"
fi
psql_super "ALTER USER $dbuser WITH PASSWORD '$dbpass'" >/dev/null
if ! psql_super "SELECT 1 FROM pg_database WHERE datname='$dbname'" | grep -q 1; then
    psql_super "CREATE DATABASE $dbname OWNER $dbuser" >/dev/null
    echo "[+] Created database $dbname"
fi

# --- 6. Demo bank .env, role and database (separate login, no rights on BankShield) ----
if [ ! -f "$ROOT/demobank/.env" ]; then
    cp "$ROOT/demobank/.env.example" "$ROOT/demobank/.env"
    bankpw="$("$VENV_PY" -c 'import secrets; print(secrets.token_hex(24))')"
    sed -i -E "s|^DEMOBANK_POSTGRES_PASSWORD=.*|DEMOBANK_POSTGRES_PASSWORD=$bankpw|" "$ROOT/demobank/.env"
    echo "[*] Created demobank/.env with a random password."
fi
sed -i -E "s|^DEMOBANK_POSTGRES_PORT=.*|DEMOBANK_POSTGRES_PORT=$PG_PORT|" "$ROOT/demobank/.env"
bankpw="$(env_val "$ROOT/demobank/.env" DEMOBANK_POSTGRES_PASSWORD)"
if ! psql_super "SELECT 1 FROM pg_roles WHERE rolname='demobank_user'" | grep -q 1; then
    psql_super "CREATE ROLE demobank_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE" >/dev/null
    echo "[+] Created role demobank_user"
fi
psql_super "ALTER ROLE demobank_user PASSWORD '$bankpw'" >/dev/null
if ! psql_super "SELECT 1 FROM pg_database WHERE datname='demobank'" | grep -q 1; then
    psql_super "CREATE DATABASE demobank OWNER demobank_user" >/dev/null
    echo "[+] Created database demobank"
fi
psql_super "REVOKE ALL ON DATABASE demobank FROM PUBLIC" >/dev/null

# --- 7. Shared ingestion token (fills backend/.env, copies it to demobank/.env) --------
"$VENV_PY" "$ROOT/scripts/ingest_token.py"
# Key that signs the audit log (kept if it already exists). Before seeding, so the first rows are signed.
"$VENV_PY" "$ROOT/scripts/audit_log.py" key
"$VENV_PY" "$ROOT/scripts/mfa.py" key
chmod 600 "$ROOT/backend/.env"

# --- 8. Seed both databases (idempotent) -----------------------------------------------
( cd "$ROOT/backend" && "$VENV_PY" seed.py )     # backend reads .env relative to its CWD
"$VENV_PY" -m demobank.seed                       # demo bank reads its own absolute .env

# --- 9. Frontend dependencies ----------------------------------------------------------
( cd "$ROOT/frontend" && npm ci )

echo
echo "[+] Setup finished. Next:  bash deploy/linux/start.sh"
echo "    Backend tests:  ( cd backend && ../backend/.venv/bin/python -m pytest tests/ -q )"
