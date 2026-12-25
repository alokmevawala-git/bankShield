#!/bin/bash
set -e

sudo -u postgres psql <<'EOF'
DO $$
BEGIN
   IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'bankshield_user') THEN
      CREATE USER bankshield_user WITH PASSWORD 'BankShieldSecurePass123!';
   ELSE
      ALTER USER bankshield_user WITH PASSWORD 'BankShieldSecurePass123!';
   END IF;
END
$$;
EOF

sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname = 'bankshield'" | grep -q 1 || sudo -u postgres psql -c "CREATE DATABASE bankshield OWNER bankshield_user;"
sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE bankshield TO bankshield_user;"

echo "PostgreSQL setup complete."

