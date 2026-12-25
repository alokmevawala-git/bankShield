# Demo bank (P2b)

> **Intentionally vulnerable. Never expose it to a network.** It is the attack target for the isolated lab VM. All users, balances and passwords are fake.

**Status:** steps 2b.1 and 2b.2 done: database, fake data, bank endpoints, weaknesses and the hardened mode. It does not send events to BankShield yet (step 2b.3).

## Run (Windows, repo root, after `deploy\windows\setup.ps1`)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\pg-local.ps1 demobank
backend\.venv-win\Scripts\python -m demobank.seed
backend\.venv-win\Scripts\python -m demobank
```
Then open `http://127.0.0.1:8100/health`. `python -m demobank.seed --reset` drops the demo bank tables and reseeds them.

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

## Isolation
- Path traversal can only read planted fake files. `run/demobank-files/` (written at start-up) acts as the root of the file system, so `../../etc/passwd` returns a fake file and real files are out of reach.
- SQL injection can change or destroy the demo bank's own tables. Reseed with `--reset`.
- It has its own database (`demobank`) and its own login (`demobank_user`, random password in `demobank/.env`, git-ignored). That login has no rights on BankShield's tables, so SQL injection here cannot read them.
- It binds to 127.0.0.1. `DEMOBANK_LISTEN_HOST` accepts only a loopback or private address; `0.0.0.0` is refused.
- `cust001` to `cust060` and their account numbers match the event-level lab, so the two can be compared in step 2b.8.
