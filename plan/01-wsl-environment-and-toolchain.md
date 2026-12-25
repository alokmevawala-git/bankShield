> **Historical document.** This is the original WSL Ubuntu build guide. The project is now developed natively on Windows 11 (PowerShell) with live attacks in an isolated VM (see `improvement/PLAN.md`, phases P0 and P2b). Commands below that use WSL or `/home/alok/Project` are kept for reference only; use the relative repo root instead.

# Phase 01: WSL Ubuntu Environment & Toolchain Setup

> **Milestone**: Establish a rock-solid, production-like Linux runtime inside WSL2 Ubuntu (`/home/alok/Project`) without Docker.  
> **Estimated Duration**: 1–2 hours  
> **Prerequisites**: Windows 11/10 with WSL2 installed and Ubuntu distribution configured.

---

## 🎯 Objectives & Deliverables

1. **WSL2 System Configuration**: Verify WSL2 kernel, verify systemd support for service management.
2. **APT Toolchain**: Install system packages (build tools, Python 3.12+, PostgreSQL, libraries).
3. **Database Server**: Initialize, start, and secure local PostgreSQL with `bankshield_user` and `bankshield` database.
4. **Node.js Environment**: Install Node.js LTS (v20+) and `npm` in WSL for the React + Vite frontend.
5. **Python Virtual Environment**: Create an isolated `.venv` inside `backend/` and install foundational Python packages.
6. **Project Directory Scaffolding**: Create the complete multi-tier folder structure and `.gitignore`.
7. **Baseline Verification**: Run sanity checks on all runtimes and services.

---

## 📋 Step-by-Step Implementation

### Step 1.1: Verify WSL2 Systemd Configuration

WSL2 supports `systemd`, which allows standard Linux service commands (`systemctl start postgresql`) to work identical to an Ubuntu server or VM.

Run the following in WSL Ubuntu terminal:
```bash
# Check if systemd is running as PID 1
ps -p 1 -o comm=
# Expected output: systemd
```

If it does not output `systemd`, configure WSL to enable it:
```bash
sudo bash -c 'cat <<EOF > /etc/wsl.conf
[boot]
systemd=true
[network]
generateResolvConf=true
EOF'
```
*(If modified, restart WSL from Windows PowerShell: `wsl --shutdown`, then re-enter WSL).*

---

### Step 1.2: System Package Update & Installation

Update package lists and install essential system build dependencies:

```bash
cd /home/alok/Project

sudo apt update && sudo apt upgrade -y
sudo apt install -y \
  git curl wget build-essential \
  python3 python3-pip python3-venv python3-dev \
  libpq-dev \
  postgresql postgresql-contrib \
  net-tools
```

---

### Step 1.3: Install Node.js LTS (v20+) for React/Vite

Install the active NodeSource LTS repository for Ubuntu:

```bash
# Set up NodeSource LTS repository
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -

# Install Node.js and npm
sudo apt install -y nodejs

# Verify versions
node --version  # Should output v20.x or higher
npm --version   # Should output v10.x or higher
```

---

### Step 1.4: Configure and Secure PostgreSQL

Start the PostgreSQL service and enable it to run on boot:

```bash
# Start and enable PostgreSQL service
sudo systemctl enable --now postgresql
sudo systemctl status postgresql --no-pager
```

Create the application database user and database with proper privileges:

```bash
# Access PostgreSQL superuser CLI
sudo -u postgres psql -c "CREATE USER bankshield_user WITH PASSWORD 'BankShieldSecurePass123!';"
sudo -u postgres psql -c "CREATE DATABASE bankshield OWNER bankshield_user;"
sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE bankshield TO bankshield_user;"
```

Verify local database connectivity:
```bash
PGPASSWORD='BankShieldSecurePass123!' psql -h localhost -U bankshield_user -d bankshield -c "SELECT current_database(), current_user, version();"
```

---

### Step 1.5: Project Directory Scaffolding

Generate the complete project folder hierarchy:

```bash
cd /home/alok/Project

# Create primary subdirectories
mkdir -p backend frontend scripts tests evidence/scenarios

# Create backend modular architecture
mkdir -p backend/app/api/v1
mkdir -p backend/app/core
mkdir -p backend/app/models
mkdir -p backend/app/schemas
mkdir -p backend/app/services
mkdir -p backend/app/detection/rules
mkdir -p backend/app/utils
mkdir -p backend/tests

# Create package __init__.py files for Python module resolution
touch backend/app/__init__.py
touch backend/app/api/__init__.py
touch backend/app/api/v1/__init__.py
touch backend/app/core/__init__.py
touch backend/app/models/__init__.py
touch backend/app/schemas/__init__.py
touch backend/app/services/__init__.py
touch backend/app/detection/__init__.py
touch backend/app/detection/rules/__init__.py
touch backend/app/utils/__init__.py
touch backend/tests/__init__.py
```

---

### Step 1.6: Python Virtual Environment & Dependencies

Establish an isolated virtual environment inside `backend/`:

```bash
cd /home/alok/Project/backend

# Create virtual environment
python3 -m venv .venv

# Activate virtual environment
source .venv/bin/activate

# Upgrade pip
python -m pip install --upgrade pip setuptools wheel
```

Create `backend/requirements.txt`:
```
fastapi>=0.110.0,<1.0.0
uvicorn[standard]>=0.29.0,<1.0.0
pydantic>=2.7.0,<3.0.0
pydantic-settings>=2.2.0,<3.0.0
sqlalchemy>=2.0.29,<3.0.0
psycopg2-binary>=2.9.9
alembic>=1.13.1
python-jose[cryptography]>=3.3.0
passlib[bcrypt]>=1.7.4
python-multipart>=0.0.9
httpx>=0.27.0
pytest>=8.1.1
pytest-asyncio>=0.23.6
python-dotenv>=1.0.1
```

Install requirements into `.venv`:
```bash
pip install -r requirements.txt
```

---

### Step 1.7: Git Configuration & `.gitignore`

Initialize Git (if not already initialized) and configure a robust `.gitignore` to prevent credentials, virtual environments, and node modules from entering version control:

Create `/home/alok/Project/.gitignore`:
```gitignore
# Byte-compiled / optimized files
__pycache__/
*.py[cod]
*$py.class

# C extensions
*.so

# Python distribution / packaging
.Python
build/
develop-eggs/
dist/
downloads/
eggs/
.eggs/
lib/
lib64/
parts/
sdist/
var/
wheels/
*.egg-info/
.installed.cfg
*.egg

# Virtual Environments
.venv/
env/
venv/
ENV/

# Environment Variables & Secrets
.env
.env.local
.env.*.local
*.pem
*.key

# Frontend dependencies and build artifacts
frontend/node_modules/
frontend/dist/
frontend/.vite/

# Database dumps / temp files
*.sqlite3
*.db
pgdata/

# IDE / Editor folders
.vscode/
.idea/
*.swp
*.swo

# Testing & Coverage
.pytest_cache/
.coverage
htmlcov/

# Logs & Temporary telemetry
*.log
npm-debug.log*
yarn-debug.log*
yarn-error.log*
```

---

## ✅ Phase 1 Verification Checklist

Before proceeding to Phase 2, verify each of the following in WSL:

- [ ] `ps -p 1 -o comm=` outputs `systemd`.
- [ ] `python3 --version` returns Python 3.12 or newer.
- [ ] `node --version` returns v20.x or newer and `npm --version` works.
- [ ] `systemctl is-active postgresql` returns `active`.
- [ ] `PGPASSWORD='BankShieldSecurePass123!' psql -h localhost -U bankshield_user -d bankshield -c "SELECT 1;"` succeeds and returns `1`.
- [ ] `source backend/.venv/bin/activate` activates without errors.
- [ ] `python -c "import fastapi, sqlalchemy, psycopg2; print('OK')"` outputs `OK`.
- [ ] Git status confirms `.gitignore` covers `.venv` and `.env`.

