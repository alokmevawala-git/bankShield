# Security and safe-use policy

BankShield is an academic SOC research project. It ships a **deliberately vulnerable demo bank**
(`demobank/`) that exists only as a controlled attack target for the red-team lab. This document says how
to run that safely and how to report a real security issue in the platform code.

## The demo bank is intentionally vulnerable

`demobank/` has six documented weaknesses (SQL injection, path traversal, no login rate limit, IDOR, no
transfer limits, a predictable reset token) that can be switched off with `DEMOBANK_HARDENED=true`. It is a
lab target, **not** production software. Never deploy it, never expose it to a network, and never point it
at anything other than its own throwaway `demobank` database.

Outside an isolated VM, run only its tests (`python -m pytest demobank/tests`). They use an in-memory
database and open no port.

## Live attacks run only inside an isolated VM

Run the live attack scripts (`attacks/`) against the demo bank **only** inside a disposable virtual machine:

- **VirtualBox VM**, Ubuntu Server 24.04 LTS, set up with `deploy/linux/setup.sh`.
- **Host-only network adapter only.** No bridged or NAT adapter while attacking. (NAT may be enabled briefly
  for the initial `apt`/`pip`/`npm` downloads, then removed.)
- **No shared folders** between the VM and the host.
- **Snapshot before each run**, and restore or `deploy/linux/reset.sh` between runs.
- Services bind `127.0.0.1` by default. Expose them to the VM's host-only address only through `BIND_HOST`
  (which also sets the demo bank's `DEMOBANK_LISTEN_HOST`). The demo bank refuses `0.0.0.0` and any public
  address; BankShield itself does not check, so never set `BIND_HOST` to one.
- **Attack nothing except the demo bank.** The attack scripts preflight the target and refuse any host that
  is not the local demo bank.

## Lab conventions

- Simulated traffic uses the reserved **documentation IP ranges** `192.0.2.0/24`, `198.51.100.0/24` and
  `203.0.113.0/24` (RFC 5737). No real address is ever targeted.
- All users, balances, passwords, account numbers and "leaked" files in the demo bank are **invented**.
  Path traversal can only reach planted fake files under `run/demobank-files/`.
- The demo bank uses its own PostgreSQL login (`demobank_user`) with no rights on BankShield's tables, so
  SQL injection against it cannot reach the monitoring data.

## Demo credentials are throwaway

The accounts created by `backend/seed.py` and `demobank/seed.py` (for example `admin` / `AdminPass123!`)
exist only so the lab and simulations can log in to a local, disposable database. They are documented in the
README as demo-only. Never reuse them anywhere, and change every password and `SECRET_KEY` in `backend/.env`
for anything beyond a local demo.

## The audit log is tamper-evident, not tamper-proof

Changes made in the database are noticed, because the log is signed outside it. Someone who controls both the server and
the signing key (`AUDIT_SIGNING_KEY` in `backend/.env`) can still forge the log. Keep that key secret and copy
`audit-digests/` to another machine regularly. Details: `docs/06-incident-response-and-audit-logging.md`.

## Reporting a real vulnerability in the platform code

The weaknesses in `demobank/` are intentional and are **not** security issues — please do not report them.
If you find a genuine vulnerability in the BankShield platform code (`backend/`, the ingestion path, the
console), open a GitHub issue describing it, or contact the repository owner privately before disclosing.
