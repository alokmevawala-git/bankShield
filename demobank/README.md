# Demo bank (P2b)

> **Intentionally vulnerable. Never expose it to a network.** It is the attack target for the isolated lab VM. All users, balances and passwords are fake.

**Status:** step 2b.1, the skeleton only: database, fake data and `/health`. Bank endpoints and their documented weaknesses come in step 2b.2.

## Run (Windows, repo root, after `deploy\windows\setup.ps1`)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\pg-local.ps1 demobank
backend\.venv-win\Scripts\python -m demobank.seed
backend\.venv-win\Scripts\python -m demobank
```
Then open `http://127.0.0.1:8100/health`. `python -m demobank.seed --reset` drops the demo bank tables and reseeds them.

## Isolation
- It has its own database (`demobank`) and its own login (`demobank_user`, random password in `demobank/.env`, git-ignored). That login has no rights on BankShield's tables, so SQL injection here cannot read them.
- It binds to 127.0.0.1. `DEMOBANK_LISTEN_HOST` accepts only a loopback or private address; `0.0.0.0` is refused.
- `cust001` to `cust060` and their account numbers match the event-level lab, so the two can be compared in step 2b.8.
