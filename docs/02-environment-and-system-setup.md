# 02 - Environment & System Setup Guide

BankShield is developed natively on **Windows 11 (PowerShell)**. Live attack testing (phase P2b) runs in an **isolated VM** (Ubuntu 24.04 recommended). There is **no Docker**. The event-level lab needs only Python on the Windows host.

---

## 1. Windows 11 development host

### 1.1 Install the tools (once)
```powershell
winget install Python.Python.3.12
winget install PostgreSQL.PostgreSQL.16      # you choose the 'postgres' superuser password
winget install OpenJS.NodeJS.LTS
winget install Git.Git
```
Open a new PowerShell afterwards so the tools are on `PATH`. (The Microsoft Store `python` shortcut is not a real Python; use `py -3.12`.)

### 1.2 One-command setup
```powershell
.\deploy\windows\setup.ps1
```
It creates `backend\.venv-win`, installs `backend\requirements.lock` (or `requirements.txt`), copies `backend\.env.example` to `backend\.env` (demo values), creates the `bankshield_user` role and `bankshield` database, and runs `npm ci` for the frontend. It is safe to run again.

### 1.3 Daily commands
```powershell
.\tasks.ps1 test                 # pytest
.\deploy\windows\start.ps1       # backend :8000 and frontend :5173 on 127.0.0.1, logs in .\run\
.\tasks.ps1 sim                  # the 5 simulation scenarios (backend must be running)
.\deploy\windows\stop.ps1
```
Health check: `http://127.0.0.1:8000/health`. Swagger UI: `http://127.0.0.1:8000/api/v1/docs`.

> [!NOTE]
> `backend\.venv` in older checkouts is a Linux venv created in WSL. Do not reuse it on Windows.

> [!CAUTION]
> Never commit database passwords. Secrets live in `backend\.env`, which is git-ignored. The values in `.env.example` are **demo values only**.

---

## 2. Attack VM (for phase P2b, live attacks)

The VM runs the deliberately vulnerable demo bank and the attacker scripts. It must be isolated.

| Parameter | Recommended |
| :--- | :--- |
| Hypervisor | VMware Workstation or VirtualBox (Windows 11 Home has no Hyper-V) |
| Guest OS | Ubuntu 24.04 LTS (primary). A Windows guest is possible with `deploy\windows` scripts |
| CPU / RAM / Disk | 4 cores, 6 GB, 40 GB |
| Network | **Host-only** adapter. No bridged adapter, no NAT to the internet while attacking |
| Shared folders / clipboard | Off |
| Snapshots | One after OS install, one after setup, and one before each attack campaign |

### Safety rules
- Attack only the demo bank. Never point attack tools at anything else.
- Never expose the demo bank or BankShield to a real network.
- Revert to the snapshot after each campaign.

### Ubuntu setup (one clone, one script)
```bash
sudo apt update && sudo apt install -y git
git clone <repo-url> bankshield && cd bankshield
./scripts/setup_nodejs.sh && ./scripts/setup_postgres.sh && ./scripts/setup_backend_venv.sh
./scripts/start_all.sh        # binds 127.0.0.1; set BIND_HOST to the host-only address if needed
```
The scripts use paths relative to the repo. They will be replaced by a single idempotent `deploy/linux/setup.sh` in step 2b.6.

---

## 3. Project layout (target)
```
backend/     BankShield API (FastAPI, SQLAlchemy, PostgreSQL)
frontend/    React + Vite SOC console
demobank/    PLANNED (P2b): vulnerable demo bank with its own database
lab/         PLANNED (P2): event-level red-team lab
attacks/     PLANNED (P2b): live attack scripts
deploy/      windows\ (setup, start, stop); linux\ planned (P2b)
scripts/     original Linux helpers and the 5 simulation scripts
improvement/ plan, roadmap and progress tracker
docs/        technical documentation
```

---

## 4. Verification checklist
- [ ] `psql --version`, `py -3.12 --version`, `node --version` all work in a new PowerShell
- [ ] `.\deploy\windows\setup.ps1` finishes with "Setup finished"
- [ ] `.\tasks.ps1 test` is green (record the real pass count in `improvement/PROGRESS.md`)
- [ ] `.\deploy\windows\start.ps1`, then `/health` returns healthy
- [ ] `.\tasks.ps1 sim` runs all 5 scenarios
