# BankShield Improvement: Progress Tracker (v2)

> Update this file at the end of every working session.
> Plan: [PLAN.md](PLAN.md) | Order: [ROADMAP.md](ROADMAP.md) | Sources: [RESEARCH_AND_ADDONS.md](RESEARCH_AND_ADDONS.md)

**Last updated:** 2026-12-26
**Overall progress:** 3 of 11 phases done (P0, P1, P2). P2b in progress (2b.1 to 2b.7 done; 2b.8 left).

---

## 0. Next session brief

> Rewritten at the end of every session. A new session reads this first.

| Field | Value |
|---|---|
| Written on | 2026-12-26 (session 4, after 2b.6 and 2b.7) |
| Exact next step | **P2b step 2b.8**: fresh-VM rehearsal and the live-vs-event comparison table. The one-clone scripts (2b.6/2b.7) are ready; this step runs them on a real VM for the first time. Runbook: **(1)** create the VirtualBox VM (see "Needs from the user"); **(2)** `git clone` the public repo inside it; **(3)** `bash deploy/linux/setup.sh` (NAT on for the downloads); **(4)** power off, switch the adapter to host-only, take a snapshot "clean"; **(5)** `bash deploy/linux/start.sh` (optionally `BIND_HOST=<host-only addr>`), confirm `/health` on :8000 and :8100; **(6)** run `backend/.venv/bin/python -m attacks.run --campaigns all` against the demo bank over real sockets (I16); **(7)** read detections from BankShield and compare to the event-level lab baseline in `lab/results/multiseed_baseline.md`, writing the live-vs-event table (new file, e.g. `attacks/results/live_vs_event.md`); **(8)** `bash deploy/linux/reset.sh` and restore the snapshot between campaigns if needed. The Ubuntu Server 24.04.5 ISO is downloaded and SHA256-verified in Downloads (`ubuntu-24.04.5-live-server-amd64.iso`); the VM is not created yet. |
| Commands to run first | PowerShell, repo root. Start the database after a reboot: `powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\pg-local.ps1 start`. Backend tests: `powershell -NoProfile -ExecutionPolicy Bypass -File .\tasks.ps1 test` (32 pass). Repo-root tests: `backend\.venv-win\Scripts\python -m pytest lab\tests eval\tests demobank\tests attacks\tests -q` (110 pass). Start everything (incl. demo bank :8100): `.\deploy\windows\start.ps1`; reset between runs: `.\deploy\windows\reset.ps1`; stop: `.\deploy\windows\stop.ps1`. Attacks (needs both servers up, bank vulnerable): `backend\.venv-win\Scripts\python -m attacks.run --campaigns all`. |
| Files changed this session | Committed locally, **not pushed**: `e2361a2` (2b.6: `deploy/linux/_common.sh`, `setup.sh`, `start.sh`, `stop.sh`, `reset.sh`, `.gitattributes`) and `4af884b` (2b.7: `deploy/windows/reset.ps1`, `setup.ps1`, `start.ps1`, `stop.ps1`, `SECURITY.md`, `README.md`, `demobank/README.md`, `improvement/ROADMAP.md`, `improvement/PROGRESS.md`). This handoff edit to PROGRESS.md is uncommitted. Earlier P2b commits (2b.2-2b.5, I15) are also committed locally, not pushed (see session log). |
| Half-finished work | P2b: no fresh-VM rehearsal yet (2b.8); the `deploy/linux/*.sh` are `bash -n` clean and `.sh` is pinned to LF, but only fully exercised inside the VM at 2b.8. On Windows, start/reset/stop and both health endpoints were verified live this session. No live-vs-event comparison table exists yet (2b.8). |
| Needs from the user | Decide whether to push the local P2b commits (repo is public). **Before 2b.8: create the VirtualBox VM** from the downloaded ISO: Ubuntu Server 24.04.5 64-bit, 4 GB RAM, 2 CPUs, 30 GB disk, install OpenSSH server; NAT adapter during install and `setup.sh`, then switch to a host-only adapter and snapshot. Deadline (Q1): decides whether P6 and P7 fit. GeoIP source (Q3) before P3. Design doc (Q5) before P4. Approve a public benign dataset download (G18). Optional: stop the old PostgreSQL Windows service (port 5433, listens on 0.0.0.0, unused; needs admin). |
| Warnings | The demo bank is now exploitable: on the host run only its own tests, and keep it on 127.0.0.1. The GitHub repo is public. C2 and C4 are held out: never tune on them. Never evaluate or tune on `eval/data/splits/test.jsonl` before the final run (`--final` only then). The corpus benign set is author-written only (G18) and public labels are source-asserted (G19). Lab results are event-level only, from rules the author wrote; say so wherever reported. Live attacks only in the isolated VM against the demo bank. `backend/.venv` is a Linux venv: use `backend\.venv-win` on Windows. Do not bypass Windows Application Control. `backend/.env` and `.pgdata*` hold secrets and are git-ignored. Simulations A to D never fail (I9); scenario C detects nothing (I7); auto-quarantine notes fail (I11). |

---

## 1. Current stage

| Field | Value |
|---|---|
| Current phase | **P2b Demo bank and live red team**. P0, P1 and P2 are done |
| Current step | 2b.1 to 2b.7 done. Next: 2b.8 |
| Status | P0 0.1 to 0.8 done; P1 done; P2 2.1 to 2.12 done. Backend 32/32 tests, lab/eval/demobank/attacks 110/110. `deploy/linux` and `deploy/windows` one-clone scripts done (demo bank included) |
| Next action | Create the Ubuntu Server VM and run the fresh-VM rehearsal + live-vs-event comparison (2b.8). |
| Blocked? | No |

---

## 2. Phase status

Status values: Not started, In progress, Blocked, Done, Skipped (give a reason).

| Phase | Priority | Status | Started | Finished | Notes |
|---|---|---|---|---|---|
| P0 Baseline and hygiene | M | Done | 2026-12-26 | 2026-12-26 | 0.1 to 0.8 done; 0.1 to 0.6 re-verified on 2026-12-26 (setup, test, eval, lab, frontend lint and build, start/stop, sim). Exit check passed: fresh clone on Windows (after the I12 fix) and CI on Linux |
| P1 Evaluation foundation | M | Done | 2026-12-26 | 2026-12-26 | 806 samples (270 author-written, 536 public), frozen split, runner with author vs public breakdown, baseline on train+val. Gaps: benign set is author-written only (G18). |
| P2 Event-level red-team lab | M | Done | 2026-12-26 | 2026-12-26 | Generator, clock, benign model, offline and live replay (identical results), live DB reset, coverage done. 10-seed baseline with intervals; C2 and C4 held out. |
| P2b Demo bank and live red team (VM) | M for live tests | In progress | 2026-12-26 | | Vulnerable demo bank (own FastAPI app and DB), attack scripts, `deploy/linux` and `deploy/windows` one-clone scripts (demo bank included), no Docker. 2b.1-2b.7 done; 2b.8 (fresh-VM rehearsal + live-vs-event table) left. After P2, before P3. |
| P3 Detections and hardening | M | Not started | | | |
| P4 Correlation engine | M | Not started | | | |
| P5 Risk-based alerting | M | Not started | | | |
| P6 Engineering hardening | R | Not started | | | |
| P7 Analyst console | R | Not started | | | |
| P8 Rigor and experiments | M | Not started | | | |
| P9 Documentation and delivery | M | Not started | | | |

---

## 3. Done

### Before this effort (original build; README claims, **not yet verified**)
- [x] FastAPI backend, PostgreSQL, React SOC console (7 views).
- [x] 7 detection rules, 4-factor risk score, incident lifecycle, audit log, GRC mapping.
- [x] Application-layer IPS middleware with auto-quarantine.
- [x] 25 pytest tests and 5 attack simulation scripts (README says they pass; confirm in P0).

### Improvement work
- [x] 2026-12-26: Project review, research, plan v1, then plan v2 (correlation, risk-based alerting, event-level lab).
- [x] 2026-12-26: Code check: events accept client timestamps and rules use `event.timestamp`, so a simulated clock works.

- [x] 2026-12-26: P1.1 to P1.8 done (1.2 and 1.9 partly): `eval/` with a 270-sample author-written corpus, hash-frozen 60/20/20 split, runner, metrics with Wilson CIs, 6 passing tests, and `eval/results/baseline.json` (train+val only). Baseline findings: the SQLi rule has a 15.5% false-positive rate on benign text (it fires on `#`, `--` and "select ... from"), and misses quote-based boolean forms (plain recall 0.75). Command injection has false positives on query strings such as `&id=42`. Evasion recall is only 0.26 overall; every command-injection and scanner evasion was missed.
- [x] 2026-12-26: P2.1 to P2.11 mostly done (2.6 and 2.8 partial): `lab/` generator with 6 campaigns plus 5 regression scenarios, simulated clock, benign model, in-process offline replay on SQLite, coverage reports, 14 lab tests (20 lab+eval tests pass). Findings (seed 1, existing rules only): C3 spraying is only 12% caught when fast and 0% when slow; C4 structuring, C5 impossible travel and C6 insider bulk access are 0% at every speed; C1 falls from 75% to 35% when slowed; S1 brute force drops from 50% to 0%. Every detection becomes its own incident (89 detections, 89 incidents), which is the no-correlation baseline for RQ1. Scenario S3 (the original privilege-abuse simulation) yields no detection, because `/api/v1/audit` is not in `ADMIN_RESOURCES`, so the README's claim for scenario C looks wrong (to confirm with PostgreSQL in P0).
- [x] 2026-12-26: P1.2 and P1.9 done. Downloaded 139 text files (2.5 MB) from SecLists, PayloadsAllTheThings and OWASP CRS at pinned commits (user approved). Built `eval/build_public.py` with rule-independent filters, merged into a 806-sample corpus, re-split (near-duplicates forced into train), baseline re-run on train+val. A new test found a dedupe bug (wrapped vs bare payloads) before any result was used; fixed. Main finding: recall on public payloads is far below author-written (command injection 0.07 vs 0.86, path traversal 0.31 vs 0.82, SQL injection 0.58 vs 0.68), so the earlier baseline was optimistic. Old baseline kept as `eval/results/baseline_author_only.json`.
- [x] 2026-12-26: P2b.2 done. Bank endpoints with six documented weaknesses, each tested as an attack in vulnerable and hardened mode (38 new tests). Also run on PostgreSQL in a temporary schema: injection works only when vulnerable, 15 parallel transfers cannot overdraw, 15 parallel guesses stop at 5 when hardened.
- [x] 2026-12-26: P2b.3 done. Every bank request becomes a BankShield event through a background queue. An end-to-end test runs a C1-style attack on the bank and BankShield's real endpoint raises four different rules (scanner, brute force, privilege abuse, SQL injection).
- [x] 2026-12-26: P2b.4 done. `POST /api/v1/events` needs a service token. Live check with both servers running (bank hardened, loopback): bank events arrived and were stored, a request without the token got 401, and all 5 simulations ran.
- [x] 2026-12-26: P2b.5 done. `attacks/` drives real HTTP attacks (C1-C6) at the demo bank with a safety preflight (refuses non-demo-bank or non-local targets) and writes ground-truth labels. A live C1 end-to-end test raises scanner, brute-force and privilege-abuse rules through BankShield's real engine. Real two-server socket run deferred to 2b.8 (auto mode blocked launching servers this session).
- [x] 2026-12-26: P2b.6 done. `deploy/linux/` one-clone scripts for Ubuntu Server 24.04: `_common.sh` helper (repo-relative, private `.pgdata` cluster on 127.0.0.1:5440, binary locate, `psql_super`) plus `setup.sh` (venv `backend/.venv`, lockfile install, cluster, both databases and roles, token, both seeds, `npm ci`), `start.sh` (BankShield :8000, demo bank :8100, frontend :5173, `BIND_HOST`/`DEMOBANK_HARDENED` overrides, `setsid` process groups, logs/PIDs in `run/`), `stop.sh` (group kill; `--all` also stops the cluster), `reset.sh` (reuses the guarded `lab.runner.reset_live_db`, then reseeds both). `bash -n` clean (shellcheck not installed on the host); full VM rehearsal is 2b.8. Replaces `scripts/setup_backend_venv.sh`, resolving I13 and I4.
- [x] 2026-12-26: P2b.7 done. Windows `setup.ps1`/`start.ps1`/`stop.ps1` extended for the demo bank (setup now runs `pg-local.ps1 demobank` + `demobank.seed`; start launches `python -m demobank` on :8100 with `DEMOBANK_LISTEN_HOST`/`DEMOBANK_HARDENED`; stop covers it). New `deploy/windows/reset.ps1`. New root `SECURITY.md` (vulnerable demo bank, isolated-VM rules, documentation IP ranges, demo credentials, how to report real issues). README section 2 rewritten for `deploy/linux`, the stale "port 5432" note fixed, section 3 expanded and linked to SECURITY.md; `demobank/README.md` status updated. Verified live on Windows: start -> both health endpoints (VULNERABLE), reset (security_events 1340 -> 0, demo bank reseeded to 62 users), stop (all three down); hardened mode confirmed (`/health` hardened=true). Tests still 32 + 110.
- [~] 2026-12-26: P0.5, P0.6, P0.7 drafted, uncommitted and not run: hygiene checked (`backend/.env` is git-ignored and untracked, only `.env.example` is tracked), `Makefile`, `.github/workflows/ci.yml`, `.venv-win/` added to `.gitignore`.
- [x] 2026-12-26: Read the 5 `scripts/sim_*.py`: they only send HTTP to 127.0.0.1:8000, with no `subprocess`, sockets or file deletion.

*(Add one line per finished step: `P2.5 [date]: what was done, result file or commit.`)*

---

## 4. Issues faced

| ID | Date | Phase | Issue | Impact | Status | Resolution |
|---|---|---|---|---|---|---|
| I1 | 2026-12-26 | P0 | Windows shell has only the Microsoft Store `python` stub, and no `psql` or `node` | Cannot run tests or the app on Windows yet | Resolved | Python 3.12, Node and PostgreSQL are installed |
| I2 | 2026-12-26 | P0 | `backend/.venv` is a Linux venv created in WSL (`/home/alok/Project`) | Unusable on Windows | Workaround | New venv at `backend\.venv-win` (git-ignored) |
| I3 | 2026-12-26 | P0 | `winget install Python.Python.3.12` was blocked by auto mode | 0.1 blocked | Resolved | Python 3.12 is installed; setup passed from a fresh clone |
| I5 | 2026-12-26 | P0 | Silent winget install of PostgreSQL set an unknown superuser password (server on port 5433, listening on 0.0.0.0); Windows blocks uninstall; PowerShell execution policy blocks scripts | Could not use the system server | Resolved | `deploy/windows/pg-local.ps1` creates a private cluster in `.pgdata` on 127.0.0.1:5440 with a generated password (git-ignored); `backend/.env` uses port 5440. Run scripts with `powershell -ExecutionPolicy Bypass -File`. The old system server is unused; stop its service to close the 0.0.0.0 exposure |
| I8 | 2026-12-26 | P0 | `seed.py` and `app/models/__init__.py` never registered `BlockedIP`, so a fresh DB lacked `blocked_ips` (3 IPS/privilege tests failed) | README test claim only true on an older DB | Resolved | Exported `BlockedIP`, imported in `seed.py`; 25/25 pass |
| I6 | 2026-12-26 | P2 | Scanner-fuzzing rule (`NETWORK_RECON_FUZZING`) uses `datetime.now()`, so it cannot fire on simulated timestamps | That rule is not testable in the lab | Open | Fix in P3 or P6 (use `event.timestamp`); noted in `lab/README.md` |
| I7 | 2026-12-26 | P2 | Original scenario C (privilege abuse) produces no detection: `/api/v1/audit` is not in `ADMIN_RESOURCES` | README claim wrong | Open (confirmed 2026-12-26: 0 detections on a clean DB) | Fix the rule or the scenario in P3 |
| I9 | 2026-12-26 | P0 | Simulation harness prints SUCCESS regardless; only scenario E asserts. Counts also accumulate across runs and pytest (seen again in the fresh clone: C printed 1, but that detection came from pytest). `requests` was missing from requirements | A to D cannot fail | Partly fixed (`requests` added) | Add assertions and a clean-DB reset to the harness (P6) |
| I10 | 2026-12-26 | P0 | P0 re-check found: `setup.ps1` required `psql` on PATH (not set by the installer) and never seeded the DB; CI never seeded the DB; `npm audit` reports 3 vulnerabilities (axios, follow-redirects, vite: 2 high, 1 critical) | Fresh clone and CI would fail; frontend deps vulnerable | Setup and CI fixed; npm Open | Update frontend deps in P6 and re-run `npm audit` |
| I11 | 2026-12-26 | P2 | `ips_service.evaluate_auto_quarantine` builds `IncidentNote(author_username=...)`, a field that does not exist (model needs `author_id`, a non-null FK). The IP is still quarantined, but the SOAR containment note is never written (9 failures in the live run) | Incident audit trail loses the auto-mitigation entry; warning in logs | Open | Needs a decision on a system author (seeded system user or nullable author). Fix in P3 or P6 |
| I12 | 2026-12-26 | P0 | Fresh-clone check: `setup.ps1` hangs forever after `initdb`, because `pg-local.ps1` used `Start-Process -Wait`, which also waits for the PostgreSQL server | Setup never finishes on a new Windows machine (hidden when the cluster is already running) | Resolved | Wait only for `pg_ctl` (`-PassThru` and `WaitForExit`). Second fresh clone: setup 84 s with cached pip packages, 25/25 and 26/26 tests, lint and build pass. `baseline-v0` still has the bug |
| I13 | 2026-12-26 | P2b | `scripts/setup_backend_venv.sh` checks for `passlib`, which is not in the requirements (found by reading, not run) | Ubuntu setup will probably fail at that check | Resolved 2026-12-26 | Replaced by `deploy/linux/setup.sh` (2b.6), which has no passlib check. The old script is left in place but the README no longer points to it |
| I14 | 2026-12-26 | P1 | First CI run of the eval tests failed (`2200101`): the frozen split hashes were taken from CRLF files, and Linux checks them out with LF | `verify_frozen` and `run_eval` would refuse to run on Linux; data unchanged | Resolved (CI green on `dce4e64`, [run](https://github.com/alokmevawala-git/bankShield/actions/runs/51865778197)) | `eval/hashing.py` normalises newlines before hashing. The recorded hashes were not changed |
| I15 | 2026-12-26 | P2b | An attack from the bank's own address (for example both on 127.0.0.1) makes BankShield quarantine that address, and it then refuses the bank's events with HTTP 403 | Detection goes blind part-way through a same-machine attack | Resolved 2026-12-26 | The IPS quarantine now exempts `POST /events` carrying the valid ingestion token, so a quarantined server keeps reporting. End-to-end test confirms a same-address attack stays fully visible. |
| I16 | 2026-12-26 | P2b | Auto mode blocked launching BankShield + demo bank together to run live attacks over real sockets (flagged as destructive) | The real-socket live run is unverified this session; in-process end-to-end test still passes | Open | Run it in the VM at 2b.8, or with the user's approval / a Bash permission rule |
| I4 | 2026-12-26 | P0 | `scripts/start_*.sh` bound `0.0.0.0` and hard-coded `/home/alok/Project` | Exposed the API on the network; not portable | Resolved 2026-12-26 | Replaced by `deploy/linux/*.sh` (2b.6): repo-relative, bind 127.0.0.1 with a `BIND_HOST` override, private cluster, no systemd/sudo. `bash -n` clean |

Status values: Open, Workaround, Resolved.

---

## 5. Needs to be addressed

### Known gaps
"Checked" means confirmed by reading the code. "Reported" means taken from the README or the review, not run.

| ID | Gap | Source | Phase | Priority |
|---|---|---|---|---|
| G1 | ~~Tests and simulations not run~~ Resolved 2026-12-26: 25/25 tests, 5 simulations run (A to D do not assert, I9) | Checked | P0 | Done |
| G2 | Dependencies frozen (`requirements.lock`); CI installs from the lockfile and the first run is green (2026-12-26). CI also runs the lab, eval and demo bank tests | Checked | P0 | Done |
| G3 | ~~No labeled data or detection metrics~~ Resolved in P1 and P2: 806-sample corpus, 10-seed lab baseline | Checked | P1 | Done |
| G4 | Detectors are independent, with no correlation across events | Checked | P4 | High |
| G5 | Regex rules likely bypassable by encoding | Reported (not tested) | P3 | High |
| G6 | Risk is per event. Weights 40/25/20/15 and thresholds 60/85 are unjustified | Checked | P5 | High |
| G7 | ~~`/events` ingestion has no authentication dependency~~ Resolved 2026-12-26 (2b.4): service token, refused when none is configured. Rate and size limits remain (P6.3) | Checked | P2b | Done |
| G8 | `X-Forwarded-For` first value is trusted unconditionally | Checked | P6 | High |
| G9 | Docstring says detection runs asynchronously, but it runs inline | Checked | P6 | Low |
| G10 | No banking API, so the lab can only generate events. **Addressed by P2b** (demo bank as live target) | Checked | P2 (state limitation), P2b | Medium |
| G11 | IPS blacklist is in memory only | Reported | P6 / extras | Medium |
| G12 | NIST mapping uses CSF 1.1 names (`PR.AC`) | Reported | P6 | Medium |
| G13 | Audit log described as "immutable" | Reported | P6 / X2 | Medium |
| G14 | No benchmarks (throughput, latency) | Checked | P8 | Medium |
| G15 | Limitations and threats to validity not documented | Checked | P9 | Medium |
| G16 | ~~No setup scripts for a fresh VM (one clone, one script, then run)~~ Resolved 2026-12-26 (2b.6/2b.7): `deploy/linux/setup.sh` and `deploy/windows/setup.ps1` do one-clone setup incl. the demo bank | Checked | P2b | Done |
| G17 | ~~Old `.sh` scripts hard-code `/home/alok/Project` and assume WSL~~ Resolved 2026-12-26 (2b.6): `deploy/linux/*.sh` are repo-relative, no WSL, private cluster. Old scripts left in place but unused | Checked | P2b | Done |
| G18 | Benign samples are all author-written (122 of 806, prevalence about 85% malicious), so FPR and precision rest on author text. Public benign traffic needed | Checked | P1 follow-up / P8 | High |
| G19 | Labels on the 536 public samples are source-asserted (about 4 of 48 inspected looked questionable). Hand-label a sample or report it as a threat to validity | Checked | P8 / P9 | Medium |

### Open questions
| ID | Question | Needed by | Decision |
|---|---|---|---|
| Q1 | Submission deadline? It decides whether P6, P7 and extras fit. | Now | |
| Q2 | Will a thin demo bank API be added later to make the lab a true red team? | After P4 | **Decided 2026-12-26: yes, add a bank system (P2b).** |
| Q3 | Which GeoIP source for impossible travel (offline GeoLite2 license terms)? | P3 start | |
| Q4 | Which RBI direction applies, and what do its SOC rules say? | P6 | |
| Q5 | Is the design document for temporal correlation available to base P4 on? | P4 start | |
| Q6 | Which hypervisor for the attack VM? Windows 11 Home has no Hyper-V, so VMware Workstation or VirtualBox. | P2b start | **Decided 2026-12-26: VirtualBox** (7.2.6 already installed). |
| Q7 | Guest OS in the VM? | P2b start | **Decided 2026-12-26: a new Ubuntu Server 24.04 LTS 64-bit VM.** No desktop, so the console is opened from the host browser through an SSH tunnel. |
| Q8 | GitHub remote URL and public or private repo? Push only after the user approves. | P2b end | **Decided 2026-12-26: `origin` = `alokmevawala-git/bankShield`, stays public.** |

---

## 6. Metrics tracker (fill in as phases complete)

| Metric | Baseline | Latest | Target |
|---|---|---|---|
| pytest passed / total | ? / 25 | 31 / 31 (2026-12-26, 6 token tests added in 2b.4) | all |
| Simulation scenarios passing | ? / 5 | 4 / 5 produce a detection; C gives 0 (2026-12-26, clean DB) | 5 / 5 |
| SQLi recall / FPR (train+val, all; test not yet run) | 0.750 / 0.155 (author only, 270 samples) | 0.594 (author 0.675, public 0.581) / 0.155 | |
| Command injection recall / FPR (train+val, all) | 1.000 plain, author only / 0.031 | 0.257 (author 0.857, public 0.071) / 0.031 | |
| Path traversal recall / FPR (train+val, all) | 1.000 plain, author only / 0.000 | 0.444 (author 0.815, public 0.306) / 0.000 | |
| Evasion recall, any rule (train+val) | 0.259 (27 samples) | 0.411 (56 samples) | |
| Lab: campaign events detected, fast / normal / low-and-slow (seed 1) | C1 75/35/35%, C2 100/100/100%, C3 12/0/0%, C4 0/0/0%, C5 0/0/0%, C6 0/0/0% | 10 seeds, mean (95% CI): C1 75/35/35%, C3 20.6 (16.6 to 24.6)/0/0%, C5 and C6 0/0/0%; held out: C2 100/100/100%, C4 0/0/0%. No CI means every seed gave the same value | |
| Alerts per incident (no correlation) | 1.0 (89 detections gave 89 incidents, fast run; identical live on PostgreSQL and offline on SQLite) | | |
| Alerts per incident (with correlation) | | | |
| Chain precision / recall | | | |
| Low-and-slow detection rate (per-event) | | | |
| Low-and-slow detection rate (accumulated risk) | | | |
| Benign events flagged (fast / normal / slow, seed 1) | 25/990, 19/990, 19/990 (28% of hard negatives flagged) | 10 seeds, development stream: 2.5% (2.1 to 2.9), 2.2% (1.7 to 2.7), 2.2% (1.9 to 2.5); hard negatives 23% to 24% | |
| Ingestion throughput (events/s) | | | |
| Detection latency p95 (ms) | | | |

---

## 7. Decision log

| Date | Decision | Reason |
|---|---|---|
| 2026-12-26 | Thesis contribution is temporal correlation plus risk-based alerting. ML is optional. | Matches the designed architecture slide and the alert-correlation research. |
| 2026-12-26 | The red-team lab is event-level (it generates labeled events). It stays the source of the reproducible thesis numbers. | No banking API exists, and event replay is deterministic. |
| 2026-12-26 | Develop on the Windows 11 host (PowerShell). WSL is optional, not required. | User request. No second OS is needed for the mandatory path. |
| 2026-12-26 | No Docker. Ship setup scripts (`deploy/linux`, `deploy/windows`) instead. | User choice; keeps the CLAUDE.md rule. |
| 2026-12-26 | Add a demo bank (separate FastAPI app with its own DB, deliberate documented weaknesses, `DEMOBANK_HARDENED` toggle) as the live attack target. New phase P2b. | User request ("add a bank system"). Makes live attacks real. |
| 2026-12-26 | Live attacks run only inside an isolated VM (host-only network, snapshots, no shared folders) against the demo bank. One GitHub repo, one clone, one setup script. | Safety, and easy reuse on the VM. |
| 2026-12-26 | Use a private PostgreSQL cluster in `.pgdata` (127.0.0.1:5440, generated password in a git-ignored file) instead of the system server. | The silent install left an unknown superuser password and Windows blocked the uninstall. Needs no admin rights and matches what the VM scripts will do. |
| 2026-12-26 | Add a public payload corpus (SecLists, PayloadsAllTheThings, OWASP CRS) with rule-independent filters; keep the author-written set; report both. | User approved. Measures the "author wrote both sides" bias, which turned out large (command injection recall 0.86 vs 0.07). |
| 2026-12-26 | Near-duplicates are forced into the train split; the test split is frozen after the public merge. | Prevents leakage; the test split had never been evaluated, so re-splitting was safe. |
| 2026-12-26 | Keep the GitHub repo public, including plans and evaluation data. CI installs from `requirements.lock`. | User choice; CI then tests the same versions as development. |
| 2026-12-26 | Hold out C2 (detected fully today) and C4 (missed fully today). They run as a separate stream behind `--include-held-out`; `all` now excludes them. | User approved. One easy and one hard case. Weak hold-out, because the author wrote them and has seen their baseline. |
| 2026-12-26 | The demo bank uses its own PostgreSQL login with no rights on BankShield's tables, and refuses to listen on 0.0.0.0 or a public address. | SQL injection against it must not reach the monitoring data. Checked: `permission denied for table users`. |
| 2026-12-26 | Lab intervals use the seed as the sampling unit (t interval), never pooled events. | Events within a campaign are not independent, so pooling would give intervals that are too narrow. |
| 2026-12-26 | Path traversal in the demo bank is real but limited to a folder of planted fake files (`run/demobank-files`). | The attack still succeeds and is logged the same way, but real files on the machine cannot leak. |
| 2026-12-26 | Hardened limits: 5 logins per user and 20 per IP in 15 minutes, 10,000 per transfer, 20,000 per 24 hours. | Lab choices, not a standard. 10,000 matches the limit that campaign C4 stays under; the daily total is what stops structuring. |
| 2026-12-26 | Attack VM: VirtualBox with a new Ubuntu Server 24.04 64-bit VM (4 GB, 2 CPUs, 30 GB). The existing SEED VM is not used. Services stay on 127.0.0.1 in the VM; the console is reached through an SSH tunnel. | VirtualBox is installed. SEED is Ubuntu 16.04 32-bit: Python 3.5, no Node 22 build, out of support. |
| 2026-12-26 | Bank events carry only what a normal application log knows, never whether a request was an attack (for example, reading another customer's account is not flagged). | A label in the event would leak ground truth and inflate detection results. |
| 2026-12-26 | IPS quarantine exempts `POST /events` sent with the valid ingestion token. | A monitored server that shares the attacker's address (or is the target) must keep delivering telemetry; losing it would blind detection and understate results. The token is the gate, so a quarantined IP still cannot reach anything else. |
| 2026-12-26 | The ingestion token is a separate shared secret, not a user login. With no token configured, every event is refused. One token is shared by all senders. | An analyst session must not be able to inject events, and a forgotten setting must not leave ingestion open. Per-sender tokens would be better practice but are not needed for the lab. |
| 2026-12-26 | Do not fix I11 (auto-quarantine note author) yet. | Needs a decision on a system author; deferred to P3 or P6 so the baseline stays comparable. |

---

## 8. Session log

| Date | Phase and steps | What was done | Time spent |
|---|---|---|---|
| 2026-12-26 | P2b 2b.7 | Windows scripts extended for the demo bank (setup/start/stop), new `reset.ps1`, root `SECURITY.md`, README VM safety guide + `deploy/linux` runbook, `demobank/README` status. Verified live: start/reset/stop, both health endpoints, hardened + vulnerable. Tests 32 + 110. Resolved G16. | |
| 2026-12-26 | P2b 2b.6 | `deploy/linux/` scripts (`_common.sh`, `setup.sh`, `start.sh`, `stop.sh`, `reset.sh`): repo-relative, private `.pgdata` cluster on 5440, `BIND_HOST` override, no Docker. `bash -n` clean; full VM run is 2b.8. Resolved I13, I4, G17. Earlier in the session the first draft was reverted at the user's request, then rewritten under an approved plan. | |
| 2026-12-26 | P2b 2b.5 start | Added the I15 fix: IPS quarantine exempts authenticated event ingestion (3 new tests). Resolved I15. | |
| 2026-12-26 | P2b 2b.5 | attacks/ package (C1-C6), safety preflight, source-IP rotation, ground-truth labels, 12 tests incl. live C1 detection. Ubuntu Server ISO download started. Auto mode blocked the real two-server run (I16). | |
| 2026-12-26 | P2b 2b.4 | Ingestion token for the backend and every sender, `scripts/ingest_token.py`, 11 new tests, live check of both servers. VM changed to Ubuntu Server 24.04. | |
| 2026-12-26 | P2b 2b.3 | Event middleware and background sender, 16 new tests, end-to-end detection check. Found I15. GitHub CLI installed, CI confirmed green on `dce4e64`. VM choice: VirtualBox (Xubuntu first, then changed to Ubuntu Server 24.04). | |
| 2026-12-26 | P2b 2b.2 | Bank endpoints, six weaknesses, `DEMOBANK_HARDENED`, 38 new tests, PostgreSQL check, README table. |  |
| 2026-12-26 | Handoff | CI on `2200101` failed on the frozen-split hash check (I14); reproduced with an LF clone and fixed. Next-session brief rewritten. | |
| 2026-12-26 | P2b 2b.1 | Demo bank skeleton: app, config guards, models, seed (62 users, 61 accounts, 600 transactions, names match the lab), `pg-local.ps1 demobank`, 8 tests. Ran on the real cluster; BankShield data unchanged. CI now also runs the lab, eval and demo bank tests. | |
| 2026-12-26 | P2 2.12 | `lab/multiseed.py` and `lab/holdout.py` with 5 new tests. 60 offline runs (10 seeds, 3 speeds, 2 streams). C3 fast is 20.6% on average, so the single-seed 12% was low. Every detection still becomes its own incident (2,241 of each). P2 done. | |
| 2026-12-26 | P0 exit check | Fresh-clone check on Windows (clone used port 5441, own DB untouched): first run hung (I12), passed after the fix. `start.ps1`, `stop.ps1`, health checks and all 5 simulations also ran in the clone. New detections from the simulations only: A 2, B 3, C 0 (I7), D 3, E 1 with block and release. Not yet tested: the pushed version unmodified on port 5440. README and `docs/02` setup steps rewritten. P0 done. | |
| 2026-12-26 | P0 0.7, 0.8 | Tagged `baseline-v0` on `f493661`. CI switched to `requirements.lock`, `main` pushed to the public GitHub repo, first CI run green for backend and frontend ([run](https://github.com/alokmevawala-git/bankShield/actions/runs/51862096536)). Commit `f493661`. | |
| 2026-12-26 | P1 1.2, 1.9 | Downloaded 139 public text files (user approved), built the public corpus with rule-independent filters, re-split, new baseline; test caught a dedupe bug before use. Found the author-written corpus overstated recall (cmdi 0.86 vs 0.07 on public). Commit `4a45b53`. | |
| 2026-12-26 | P2 2.6, 2.8 | Live replay reads detections and incidents from PostgreSQL; safe live DB reset (tested); live equals offline on all campaigns (seed 1, fast). Found I11. Commit `3fc4953`. | |
| 2026-12-26 | P0 0.1 to 0.6 | Private PostgreSQL cluster (`pg-local.ps1`), fixed missing `blocked_ips` table (25/25 tests), ran the simulations on a clean DB, froze dependencies, demo-credential notices, re-check found and fixed `setup.ps1` and CI bugs (no seed step, `psql` on PATH). Commit `d872dca`. | |
| 2026-12-26 | Planning and first build | Review, research, plan v2. Windows toolchain, P1 corpus and baseline (270 samples), P2 lab with offline replay and coverage at three speeds, Windows-first docs and scripts, demo bank (P2b) added to the plan. Commits `5b2c1b7`, `910a7d5`, `557c76b`. | |
