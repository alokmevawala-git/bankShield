# BankShield — Portable Project Context Export

> **Exported:** 2026-12-26  
> **Purpose:** Self-contained handoff context so you can continue working on BankShield in a new chat session, different IDE, or different directory/machine without losing progress or architectural decisions.

---

## 1. Project Identity & Current State

- **Name:** **BankShield** — Cybersecurity Monitoring, Detection, Explainable Risk, SOAR Incident Response & Active IPS Defense Platform.
- **Origin / Style:** Simulated banking security platform, strictly **No-Docker** (native Linux packages on Ubuntu).
- **Current Completion:** **Phases 01–11 implemented and verified** (including the Phase 11 IDS/IPS Active Defense vertical).
- **Maturity vs. Mini-SOC Upgrade Plan:** **~6.5 / 10** today (solid application-layer security platform; missing Suricata, YAML rules, correlation/attack chains, hash-chained audit logs, evaluation metrics, threat intel IOC cache, and ML/UEBA).

---

## 2. Locations, Git State & Environment

### Repository Locations
| Environment | Path | Role |
| :--- | :--- | :--- |
| **WSL2 Ubuntu (live runtime)** | `/home/alok/Project` | Primary dev workspace (PostgreSQL, `.venv`, Vite, tests, simulations) |
| **Windows UNC path (same live files)** | `\\wsl.localhost\Ubuntu\home\alok\Project` | Browse/open WSL files from Windows |
| **Windows local mirror (Git clone)** | `C:\Users\Alok Mevawala\Documents\BankShield` | Standalone backup clone synced via `git pull origin main` |

### Git History (branch: `main`)
Both WSL and the Windows mirror are at commit `1d2352a`:
```text
1d2352a docs:                                                                   (docs, README, plan/README, docs/11)
7906fba feat:                                                                   (Phase 11 IDS/IPS active defense merged from feature/ids-ips-active-defense)
11c1380 feat: add Phase 11 IDS/IPS active defense vertical blueprint to implementation plan
6a82f3a chore: make startup and setup shell scripts executable
f767740 feat: complete React SOC dashboard views, Tailwind styling, and simulation harness
0500b47 feat: initial commit for BankShield core platform, docs, and implementation plan
```
- Minor unstaged diff in WSL: 1 trailing newline each in `README.md` and `docs/11-ids-ips-active-defense.md`.
- Note: Commit messages on `7906fba` and `1d2352a` were truncated due to shell quoting when invoked from PowerShell→WSL.

### Runtime Toolchain
- **Host OS:** Windows 11 with WSL2 Ubuntu 24.04 LTS.
- **Database:** PostgreSQL 18 (listening on `127.0.0.1:5432`).
- **Backend:** Python 3.14.4 in `/home/alok/Project/backend/.venv`, FastAPI, SQLAlchemy 2.0, Pydantic v2, Uvicorn, Pytest 9.1.1.
- **Frontend:** Node.js 20 LTS, React 19, Vite 8.3.4, Tailwind CSS v4 (`@tailwindcss/vite`), Axios, Lucide Icons.
- **Live Server Status (as of export):** PostgreSQL running (`5432`). FastAPI (`8000`) and Vite (`5173`) are stopped — start them when resuming.

---

## 3. Quick Start & Demo Access

```bash
# Single command (WSL)
cd /home/alok/Project && ./scripts/start_all.sh

# Or two terminals (with hot reload for dev)
cd /home/alok/Project/backend && source .venv/bin/activate && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
cd /home/alok/Project/frontend && npm run dev -- --host 0.0.0.0 --port 5173
```

| Service | URL |
| :--- | :--- |
| React SOC Console | `http://localhost:5173` |
| FastAPI Swagger Docs | `http://localhost:8000/api/v1/docs` |
| Health Check | `http://localhost:8000/health` |

### Seeded Demo Accounts (`backend/seed.py`)
| Role | Username | Password | Access |
| :--- | :--- | :--- | :--- |
| Analyst | `analyst` | `AnalystPass123!` | Telemetry, detections, incident triage, IPS block/unblock (403 on `/audit`) |
| Manager | `manager` | `ManagerPass123!` | All analyst views + `RESOLVED`/`CLOSED` incident transitions + `/audit` |
| Administrator | `admin` | `AdminPass123!` | Full access |
| Customer | `demo_user` | `UserPass123!` | Standard banking user (403 on SOC/IPS/audit routes) |

---

## 4. What Is Implemented (Architecture & File Map)

### Database — 12 Tables in PostgreSQL (`backend/app/models/`)
- Core (10+1): `users`, `accounts`, `transactions`, `security_events`, `detections`, `risk_scores`, `incidents`, `incident_notes`, `audit_logs`, `controls`, `vulnerabilities`.
- Phase 11 IPS (new standalone table): `blocked_ips` (`backend/app/models/ips.py` — `id`, `ip_address`, `reason`, `source_detection_id`, `quarantined_by`, `is_active`, `created_at`, `expires_at`).
- Exported in `backend/app/models/__init__.py` and created via `Base.metadata.create_all(bind=engine)` in `backend/seed.py`.

### Backend (`backend/app/`)
- **Entrypoint:** `main.py` — FastAPI app using modern `@asynccontextmanager` `lifespan` handler to sync `IPSFirewallCache` on startup. Middleware order: `IPSFirewallMiddleware` registered before `CORSMiddleware` so `CORSMiddleware` wraps outermost (403 responses still include CORS headers).
- **API Routers (`app/api/v1/`):**
  - `auth.py` — JWT login (anti-enumeration), `/me`.
  - `events.py` — `POST /api/v1/events` ingestion, queries, stats summary.
  - `detections.py` — detection listing/filtering and resolve endpoint.
  - `incidents.py` — incident list, details, status transitions (RBAC), notes.
  - `audit.py` — read-only `GET /api/v1/audit`, restricted to `manager`/`administrator`. No UPDATE/DELETE endpoints.
  - `grc.py` — `GET /api/v1/grc/controls`, `GET /api/v1/grc/matrix` (NIST CSF `PR.AC-1`, `PR.AC-4`, `DE.AE-1`, `RS.AN-1`; PCI-DSS v4.0 `Req-10.2.1`, `Req-11.4`), `GET /api/v1/grc/vulnerabilities`.
  - `ips.py` — `GET /api/v1/ips/blocked`, `POST /api/v1/ips/block`, `DELETE /api/v1/ips/unblock/{ip_address}`, `GET /api/v1/ips/status/{ip_address}` (restricted to `analyst`/`manager`/`administrator`).
- **Perimeter Firewall Middleware (`app/core/middleware.py`):**
  - `IPSFirewallCache` — in-memory `set` synced with PostgreSQL every 30s (or immediately on block/unblock); expires stale entries automatically.
  - Client IP extraction order: `X-Forwarded-For` (first IP) → `X-Real-IP` → `request.client.host` → `127.0.0.1`.
  - Bypasses `/health`, `/docs`, `/redoc`, `/openapi.json`, `/api/v1/openapi.json`, `/favicon.ico`.
  - Returns `HTTP 403` JSON with `code: "SECURITY_QUARANTINE"` for blocked IPs.
- **Detection Engine (`app/detection/engine.py` & `rules/`):**
  - Plug-in list `RULE_EVALUATORS` with 7 Python heuristics:
    1. `brute_force.py` (`BRUTE_FORCE_SUSPECTED`)
    2. `sql_injection.py` (`SQL_INJECTION_INDICATOR`)
    3. `privilege_abuse.py` (`PRIVILEGED_ACCESS_ABUSE`)
    4. `transaction_anomaly.py` (`TRANSACTION_VELOCITY_BURST` / anomaly)
    5. `rule_command_injection.py` (`COMMAND_INJECTION_EXPLOIT`, critical, 0.95)
    6. `rule_path_traversal.py` (`PATH_TRAVERSAL_INDICATOR`, high, 0.90)
    7. `rule_network_recon.py` (`NETWORK_RECON_SCANNER` / `ACTIVITY` / `FUZZING`)
- **Services (`app/services/`):**
  - `risk_service.py` — Decomposed 0–100 score: `W_sev` (0–40) + `W_conf` (0–25) + `W_asset` (0–20) + `W_actor` (0–15). Labels: `LOW` (<30), `MEDIUM` (30–59), `HIGH` (60–84), `CRITICAL` (>=85). Calls `check_and_create_incident()` and `IPSService.evaluate_auto_quarantine()`.
  - `incident_service.py` — Auto-creates incident when score >= 60 or severity is `critical`. 6-state machine: `NEW → TRIAGED → INVESTIGATING → CONTAINED → RESOLVED → CLOSED` (`RESOLVED`/`CLOSED` require `manager`/`administrator`).
  - `ips_service.py` — `quarantine_ip()`, `unblock_ip()`, `list_blocked_ips()`, `evaluate_auto_quarantine()` (auto-bans for 2h on score >= 85 or `critical`, writes `AuditLog`, appends `[SOAR AUTO-MITIGATION]` note to incident).
  - `audit_service.py` — `record_audit_event()` using `app/utils/sanitizer.py` to recursively redact sensitive keys (`password`, `passwd`, `secret`, `token`, `access_token`, `authorization`, `api_key`, `pin`, `cvv`) to `"[REDACTED]"`.
- **Schemas (`app/schemas/`):** `auth.py`, `telemetry.py`, `ips.py` (`BlockedIPCreate`, `BlockedIPOut`, `BlockedIPStatus`).

### Frontend (`frontend/src/`)
- Single-page React app using tab navigation in `App.jsx` and Axios client in `services/api.js` (base URL `http://localhost:8000/api/v1`, attaches `bankshield_token` bearer token).
- **7 Views (`src/views/`):** `OverviewView.jsx`, `EventsView.jsx`, `DetectionsView.jsx`, `IncidentsView.jsx` (includes 1-click `Quarantine IP (<ip>)` button in detail drawer), `IpsView.jsx` (metrics, real-time cache probe, search/filter table, manual quarantine modal, 1-click unblock), `AuditView.jsx` (shows RBAC block screen for `analyst`), `GrcView.jsx` (NIST CSF & PCI-DSS cards).

### Tests & Simulations
- **Pytest (`backend/tests/`):** 25/25 passing (`test_auth.py`, `test_events.py`, `test_detections.py`, `test_incidents_and_risk.py`, `test_audit_and_grc.py`, `test_health.py`, `test_ids_ips.py`).
  - Command: `cd /home/alok/Project/backend && .venv/bin/pytest tests/ -v`
- **Frontend build:** `cd /home/alok/Project/frontend && npm run build` (clean, ~697 ms).
- **Simulations (`scripts/`):** `sim_brute_force.py` (A), `sim_sqli.py` (B), `sim_privilege_abuse.py` (C), `sim_transaction_anomaly.py` (D), `sim_ids_ips.py` (E: RCE → auto-quarantine → HTTP 403 drop → analyst unblock), orchestrated by `run_all_simulations.py`.

### Documentation
- Root `README.md` (updated with quick start, architecture diagram, credentials, testing, Windows mirror, and links).
- `docs/01`–`docs/11-ids-ips-active-defense.md` + `docs/README.md`.
- `plan/01`–`plan/11-ids-ips-active-defense-engine.md` + `plan/README.md` (updated directory tree).

---

## 5. Key Technical Gotchas (Do Not Forget)

1. **PostgreSQL Driver:** Always use `postgresql+psycopg2://` in `SQLALCHEMY_DATABASE_URI` (SQLAlchemy 2.0+ defaults `postgresql://` to `psycopg3`).
2. **Password Hashing:** Use direct `bcrypt` (`hashpw`/`checkpw`, truncated to 72 bytes); avoid `passlib.handlers.bcrypt` (breaks on `bcrypt >= 4.1.0`).
3. **Pydantic v2:** Use `model_config = ConfigDict(from_attributes=True)`, `email: str` (for `@bankshield.local`), and `examples=[...]` instead of `example=`.
4. **Tailwind CSS v4:** Uses `@tailwindcss/vite` and `@import "tailwindcss";` in `src/index.css` (do not run `tailwindcss init -p`).
5. **PowerShell → WSL Quoting:** Nested quotes/parentheses inside `wsl -d Ubuntu -e bash -c '...'` get mangled by PowerShell; prefer simple `wsl -d Ubuntu -e <cmd>` invocations or write a temporary script file when running multi-line Python/Git commands with special characters.
6. **Git Cloning from WSL UNC Path on Windows:** Requires `git -c safe.directory=* clone \\wsl.localhost\Ubuntu\home\alok\Project <target>` (due to dubious ownership warning).
7. **Always Edit in One Place:** Edit in `/home/alok/Project` (WSL). Treat `C:\Users\Alok Mevawala\Documents\BankShield` strictly as a mirror updated via `git pull origin main`.
8. **Environment Consistency Note:** Docs previously mixed "VMware Ubuntu" and "WSL2 Ubuntu"; align this clearly under the Mini-SOC plan (WSL2 for dev, VMware Ubuntu 24.04 VM for final demo & `nftables`).

---

## 6. Status vs. "Mini-SOC Improvement Plan" (Gap Audit)

The user's improvement plan upgrades BankShield from a rule-engine platform to a measurable Mini-SOC. Current status:

| Feature / Pillar | Status | Notes |
| :--- | :---: | :--- |
| Normalized event schema + MITRE/entity fields | Partial | Has `source_ip`, `username`, `resource`, `severity`, `metadata_json`; missing `device_id`, `account_id`, and MITRE technique IDs |
| Declarative YAML detection rules + tests | **Not Done** | Rules are hardcoded Python functions in `app/detection/rules/*.py` |
| Suricata IDS (`eve.json` ingestion & PCAP replay) | **Not Done** | Application-layer telemetry only; no Suricata integration |
| Multi-event correlation & attack chains | **Not Done** | Alerts escalate individually; no cross-event chaining (e.g., Account Takeover chain → 1 incident) |
| Explainable risk scoring | **Done** | 4-factor breakdown (0–100) via API & UI; configurable weights file still optional |
| Incident lifecycle & notes | **Done (85%)** | 6-state machine + RBAC + notes; missing exportable evidence package |
| Safe automated response | **Partial (70%)** | Has auto-quarantine, expiry, manual unblock, bypass list; missing `Automatic`/`Approval Required`/`Disabled` modes, global kill switch, allowlist, and `nftables` |
| Tamper-evident audit trail | **Partial (60%)** | Append-only + zero-credential sanitizer + RBAC; not yet SHA-256 hash-chained |
| Evaluation metrics (TP/FP/TN/FN, Precision, Recall, F1, FPR, MTTD, MTTR) | **Not Done** | Only scripted Scenarios A–E; no public PCAP slice (e.g. CIC-IDS2017) or benign baseline evaluation |
| Threat intelligence (offline IOC cache) | **Not Done** | Planned Tier 2 (Phase G) |
| Behavioral baselines & ML (Isolation Forest, Rules vs ML vs Hybrid) | **Not Done** | Planned Tier 2 (Phase H) |
| Attack Timeline & MITRE ATT&CK dashboard views | **Partial** | 7 views exist; missing dedicated Attack Timeline hero page & MITRE matrix view |

### Recommended Build Order (from the Plan)
1. **Phase A (Tier 1):** Normalized event schema (entity + MITRE fields), convert Python rules → declarative YAML rules with ATT&CK mapping, pytest regression harness.
2. **Phase B (Tier 1):** Randomized banking simulator + Suricata IDS (`eve.json` tailer + PCAP replay via `suricata -r`).
3. **Phase C (Tier 1):** Correlation & attack-chain engine (4–5 named chains producing 1 incident each).
4. **Phase D (Tier 1):** Configurable risk weights, factors API, incident status history, MITRE tables.
5. **Phase E (Tier 1):** Safe response upgrades (allowlist, kill switch, Automatic/Approval/Disabled modes, `nftables` on VMware VM, SHA-256 hash-chained audit logs).
6. **Phase F (Tier 1):** Measured evaluation (public PCAP slice + 6 labeled scenarios + benign traffic; Rules vs ML vs Hybrid).
7. **Phase G & H (Tier 2):** Offline IOC cache + per-user baselines & Isolation Forest.
8. **Phase I:** Attack Timeline hero view, MITRE view, STRIDE threat model, diagrams, demo video, write-up.

### Key Non-Goals (Scope Discipline)
No custom signature engine, no inline NFQUEUE IPS, no Kafka/Kubernetes/Redis/Celery/OpenSearch/MISP/paid APIs, no One-Class SVM/LOF, and no claiming CIC-IDS2017 represents banking traffic.

---

## 7. Ready-to-Paste Kickoff Prompt for a New Chat

Copy everything inside the block below when opening this project in another location or chat:

```text
I am continuing development on BankShield, a No-Docker FastAPI + PostgreSQL + React (Vite + Tailwind v4) mini-SOC platform.
- Repo path (WSL2 Ubuntu): /home/alok/Project (Windows mirror: C:\Users\Alok Mevawala\Documents\BankShield)
- Latest commit: 1d2352a (Phases 01–11 complete, including Phase 11 IDS/IPS Active Defense vertical with in-memory IPSFirewallMiddleware, blocked_ips table, 7 heuristic rules, SOAR auto-quarantine at score >= 85, /api/v1/ips/* endpoints, IpsView.jsx, and Scenario E simulation).
- Verification baseline: 25/25 Pytest tests pass (backend/.venv/bin/pytest tests/ -v), frontend builds cleanly (npm run build), Scenarios A–E pass (scripts/run_all_simulations.py).
- Key gotchas: postgresql+psycopg2:// URI, direct bcrypt (no passlib), Pydantic v2 ConfigDict, Tailwind v4 @tailwindcss/vite, additive/non-breaking changes with regression tests.
- Next goal: Upgrade BankShield from rule-engine platform to a measurable Mini-SOC (Tier 1: Phase A declarative YAML rules + MITRE ATT&CK + normalized entity schema → Phase B Suricata eve.json/PCAP → Phase C correlation/attack chains → Phase D configurable risk/MITRE → Phase E safe response modes/kill switch/hash-chained audit → Phase F evaluation metrics; Tier 2: Threat Intel + Isolation Forest).

Please inspect the repo at its current location first, confirm tests/status, and wait for my choice of which phase to start.
```
