# 02 - Environment & System Setup Guide

This guide details the step-by-step setup of the development and runtime environment for BankShield on an Ubuntu 24.04 LTS virtual machine running inside VMware Workstation.

---

## 1. Virtual Machine Sizing & Settings

Configure the virtual machine in VMware Workstation with the following parameters:

| Parameter | Recommended Specification | Notes |
| :--- | :--- | :--- |
| **VM Name** | `BankShield-Ubuntu` | Identifiable project name |
| **Guest OS** | Ubuntu Linux 64-bit | Ubuntu 24.04 LTS Desktop or Server |
| **CPU** | 4 virtual cores | Ensures smooth compilation and runtime |
| **RAM** | 6 GB | Minimum 4 GB; 6 GB allows smooth multitasking |
| **Disk Size** | 40–50 GB | Dynamically allocated single virtual disk |
| **Networking** | NAT | Simplifies internet access and host isolation |

### VMware Best Practices & Habits
* **Suspend when inactive**: Suspend the VM instead of shutting down or keeping it active when freeing RAM for your host OS.
* **Strategic Snapshots**:
  * Take **Snapshot 1** immediately following clean OS installation and updates.
  * Take **Snapshot 2** once all packages, database, and backend libraries are successfully configured.
* **Keep disk tidy**: Avoid hoarding old snapshots as they consume considerable host disk space.

---

## 2. Ubuntu OS Initial Setup

Boot the Ubuntu 24.04 LTS instance, complete the user creation wizard, open Terminal, and update the system:

```bash
sudo apt update
sudo apt upgrade -y
sudo apt autoremove -y
```

---

## 3. Package Installation

Install only the required packages to keep the VM lightweight and fast.

### Core Development & Database Packages
```bash
sudo apt install -y git curl wget build-essential python3 python3-pip python3-venv postgresql postgresql-contrib
```

Verify package installations:
```bash
python3 --version
pip3 --version
git --version
psql --version
```

### Node.js Setup (for React + Vite)
Install Node.js LTS (v20+ recommended) using NodeSource or NVM:

```bash
# Using NodeSource LTS repository
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# Verify installation
node --version
npm --version
```

> [!NOTE]
> Keep the environment minimal. Do not install heavy IDEs inside the VM (use VS Code via SSH or WSL/remote workspace from the host), and do not install container engines or heavy SIEM software at this stage.

---

## 4. Project Directory Layout

Set up the project file hierarchy:

```bash
mkdir -p ~/BankShield
cd ~/BankShield

# Root level directories
mkdir backend frontend docs tests scripts

# Backend internal modular structure
mkdir -p backend/app/{api,core,models,schemas,services,detection,utils}
mkdir -p backend/tests
```

### Suggested Project Tree
```
BankShield/
├── backend/
│   ├── app/
│   │   ├── api/          # Route handlers / endpoints
│   │   ├── core/         # Config, security, database session
│   │   ├── models/       # SQLAlchemy ORM models
│   │   ├── schemas/      # Pydantic data validation schemas
│   │   ├── services/     # Business logic & event processing
│   │   ├── detection/    # Security detection rules
│   │   └── utils/        # Helper functions & formatters
│   ├── tests/            # Pytest test cases
│   └── requirements.txt
├── frontend/             # React + Vite application
├── docs/                 # System & security documentation
├── scripts/              # Seed scripts, simulation scripts
└── README.md
```

---

## 5. Python Virtual Environment

Create and activate an isolated Python environment for the backend:

```bash
cd ~/BankShield/backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Install backend dependencies:
```bash
pip install fastapi uvicorn sqlalchemy psycopg2-binary pydantic python-jose passlib[bcrypt] python-multipart pytest httpx
pip freeze > requirements.txt
```

> [!TIP]
> Always verify that your terminal prompt shows `(.venv)` before running Python commands or installing packages.

---

## 6. PostgreSQL Database Setup

### Service Initialization
```bash
sudo systemctl enable --now postgresql
sudo systemctl status postgresql
```

### User & Database Creation
Switch to the postgres user and launch the interactive shell:
```bash
sudo -u postgres psql
```

Inside PostgreSQL shell, execute:
```sql
CREATE USER bankshield_user WITH PASSWORD 'CHANGE_THIS_PASSWORD';
CREATE DATABASE bankshield OWNER bankshield_user;
\q
```

### Verify Connection
```bash
psql -h localhost -U bankshield_user -d bankshield
# Enter the password when prompted, then type \q to exit.
```

> [!CAUTION]
> Never commit database passwords to Git. Store database URLs and secrets in a `.env` file in the `backend/` directory, and ensure `.env` is listed in your `.gitignore`.

---

## 7. FastAPI Initial Verification

Create a minimal health check endpoint in `backend/app/main.py`:

```python
from fastapi import FastAPI

app = FastAPI(title="BankShield API")

@app.get("/health")
def health():
    return {"status": "healthy", "project": "BankShield"}
```

Run the development server:
```bash
cd ~/BankShield/backend
source .venv/bin/activate
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Verify by navigating to:
* Health Endpoint: `http://127.0.0.1:8000/health` (returns JSON status)
* Swagger UI Docs: `http://127.0.0.1:8000/docs` (interactive OpenAPI documentation)

