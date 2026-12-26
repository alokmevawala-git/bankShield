# Demo bank (P2b)

> **Intentionally vulnerable. Never expose it to a network.** It is the attack target for the isolated lab VM. All users, balances and passwords are fake.

**Status:** steps 2b.1 to 2b.5 done: database, fake data, bank endpoints, weaknesses, hardened mode,
authenticated security events and the live attack scripts (`attacks/`). The one-clone setup scripts for both
hosts are in `deploy/windows` and `deploy/linux`.

## Run
`deploy\windows\setup.ps1` (Windows) and `deploy/linux/setup.sh` (the Ubuntu VM) already create the demo
bank's database, seed it and start it with `start.ps1` / `start.sh` on port 8100. To drive it by hand from
the repo root after setup:
```powershell
# Windows
backend\.venv-win\Scripts\python -m demobank.seed
backend\.venv-win\Scripts\python -m demobank
```
```bash
# Ubuntu VM
backend/.venv/bin/python -m demobank.seed
backend/.venv/bin/python -m demobank
```
Then open `http://127.0.0.1:8100/health`. `python -m demobank.seed --reset` drops the demo bank tables and
reseeds them (or use `deploy\windows\reset.ps1` / `deploy/linux/reset.sh`, which also clear BankShield's IP blocks).

**Outside the isolated VM, run only the tests** (`python -m pytest demobank/tests`). They use an in-memory database and open no port.

## Endpoints (under `/api/v1`)
| Endpoint | Who |
|---|---|
| `POST /auth/login`, `POST /auth/password-reset/request`, `POST /auth/password-reset/confirm` | anyone |
| `GET /accounts`, `GET /accounts/{number}/balance`, `POST /banking/transfer` | logged in |
| `GET /statements/search?q=`, `GET /statements/download?file=` | logged in |
| `GET /admin/users` | admin only |

## Documented weaknesses
`DEMOBANK_HARDENED=true` in `demobank/.env` switches all of them off. `tests/test_bank.py` runs each attack in both modes. `GET /health` shows the current mode.

| Weakness | CWE | Campaign | Where | When hardened |
|---|---|---|---|---|
| SQL injection | CWE-89 | C2 | `/statements/search` | Bound parameters |
| Path traversal | CWE-22 | C2 | `/statements/download` | Only the user's own statement |
| No login rate limit | CWE-307 | C1, C3 | `/auth/login` | 5 attempts per user and 20 per IP in 15 minutes |
| IDOR (read any account) | CWE-639 | C6 | `/accounts/{number}/balance` | Owner or admin only |
| No transfer limits | CWE-799 | C1, C4 | `/banking/transfer` | 10,000 per transfer, 20,000 per 24 hours |
| Predictable reset token | CWE-340 | C1 | `/auth/password-reset/request` | Random 256-bit token |

Notes:
- Seeded passwords are weak in both modes. Hardened mode slows guessing but does not stop a slow spray from many IPs.
- There is no command injection endpoint, so that step of C2 is only an attempt in live runs.
- The hardened limits are lab choices, not a regulatory standard. Login counters, sessions and reset tokens are in memory and reset on restart.
- Reset tokens are never returned over HTTP. The "email" is `app.state.outbox`, which only tests read.

## Security events
Every request except `/health` becomes one BankShield event (`demobank/events.py`), sent in the background and in order.

| Request | Event type | Severity |
|---|---|---|
| Login: accepted / refused or rate-limited | `login_success` / `login_failed` | info / medium |
| Admin route refused | `unauthorized_access_attempt` | high |
| Transfer: done / refused | `funds_transferred` / `transfer_refused` | info / low |
| Password reset: requested / done / wrong token | `password_reset_requested` / `password_changed` / `password_reset_failed` | info / info / low |
| Admin account reads data | `data_access` | low |
| Anything else: OK / 4xx / 5xx | `web_request` | info / low / medium |

- **No hints:** an event holds only what an ordinary application log would know. Reading someone else's account looks the same as reading your own, because finding that is BankShield's job.
- **No secrets:** passwords and tokens are never sent. JSON bodies are not logged either, except the username and the transfer fields.
- **Service token:** BankShield accepts events only with its `INGEST_TOKEN`. `pg-local.ps1 demobank` copies it here; after a change, run `scripts/ingest_token.py` and restart both.
- **Payloads:** each query parameter is sent decoded once, as `param.<name>`, so BankShield sees double-encoded attacks still encoded.
- **If BankShield is down,** the bank keeps working. Up to 10,000 events wait in memory, and later ones are dropped and counted. An event that may already have arrived is never sent twice. `GET /health` shows the counts.
- **Source address:** it is the real peer address, and `X-Forwarded-For` is ignored. Attacks must not come from the bank's own address, or BankShield quarantines the bank and refuses its events (I15).

## Refusing blocked addresses
`DEMOBANK_BLOCKLIST=true` in `demobank/.env` (or in the environment) makes the bank refuse the addresses that BankShield has blocked. It is **off by default**,
so that live results stay comparable with earlier ones. Restart the bank after a change.

- A blocked address gets 403 before any endpoint runs, and the request is still sent as an event (`blocked_address` in its metadata). Only `/health` stays open.
- The list is fetched every 5 seconds from `/api/v1/ips/blocklist`, on the server in `DEMOBANK_BANKSHIELD_EVENTS_URL` and with the same service token.
- If BankShield is down, the last list stays in force and everyone else is served. `GET /health` shows whether the list is current and how many addresses are blocked.
- Without the switch, BankShield's quarantine protects only BankShield itself.
- Attacks from the computer itself (127.0.0.1) are never blocked, because BankShield's allow-list contains that address.

Limits: `docs/11-ids-ips-active-defense.md`, Blocking at the bank.

## Isolation
- Path traversal can only read planted fake files. `run/demobank-files/` (written at start-up) acts as the root of the file system, so `../../etc/passwd` returns a fake file and real files are out of reach.
- SQL injection can change or destroy the demo bank's own tables. Reseed with `--reset`.
- It has its own database (`demobank`) and its own login (`demobank_user`, random password in `demobank/.env`, git-ignored). That login has no rights on BankShield's tables, so SQL injection here cannot read them.
- It binds to 127.0.0.1. `DEMOBANK_LISTEN_HOST` accepts only a loopback or private address; `0.0.0.0` is refused.
- `cust001` to `cust060` and their account numbers match the event-level lab, so the two can be compared in step 2b.8.
