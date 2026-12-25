# BankShield Improvement: Progress Tracker (v2)

> Update this file at the end of every working session.
> Plan: [PLAN.md](PLAN.md) | Order: [ROADMAP.md](ROADMAP.md) | Sources: [RESEARCH_AND_ADDONS.md](RESEARCH_AND_ADDONS.md)

**Last updated:** 2026-12-26
**Overall progress:** 0 of 11 phases done. P0 nearly done (0.7 and 0.8 left), P1 mostly (public corpus pending), P2 mostly. P2b not started.

---

## 0. Next session brief

> Rewritten at the end of every session. A new session reads this first.

| Field | Value |
|---|---|
| Written on | 2026-12-26 |
| Exact next step | Fix PostgreSQL first (issue I5), then run `.\deploy\windows\setup.ps1`, `.\tasks.ps1 test`, `.\tasks.ps1 sim` to finish P0 0.1 to 0.4 and confirm I7. If PostgreSQL stays blocked, continue without it: P2 extras (10 seeds with confidence intervals, held-out campaigns) then P3 (normalizer, evasion suite, new detectors for C3 to C6). |
| Commands to run first | PowerShell, repo root. Tests that work now: `backend\.venv-win\Scripts\python -m pytest lab\tests eval\tests -q` (20 pass), `.\tasks.ps1 eval`, `.\tasks.ps1 lab`. After PostgreSQL is fixed: `Set-ExecutionPolicy -Scope Process Bypass`, `.\deploy\windows\setup.ps1`, `.\tasks.ps1 test`, `.\deploy\windows\start.ps1`, `.\tasks.ps1 sim`. |
| Files changed last session | New: `eval/` (corpus, split, runner, tests, baseline), `lab/` (scenarios, clock, actors, generator, runner, coverage, tests, results), `tasks.ps1`, `deploy/windows/*.ps1`, `scripts/_common.sh`, `Makefile`, `.github/workflows/ci.yml`. Edited: `backend/requirements.txt` (+pyyaml), `.gitignore`, `scripts/*.sh`, `docs/02-*`, README, CLAUDE.md, `improvement/*`, banners on `plan/*.md`. All uncommitted. |
| Half-finished work | P0: PostgreSQL 16 is installed and running but its `postgres` password is unknown and Windows blocks uninstalling it; `bankshield` role and database not created; `setup.ps1`, `start.ps1`, `.sh` scripts and `ci.yml` untested. P1: public corpus not added, test freeze not final. P2: live replay and live DB reset untested; one seed only. `deploy/linux/` not written (P2b). |
| Needs from the user | Remove and reinstall PostgreSQL yourself (Settings, Apps; may need Smart App Control off) and tell me the new `postgres` password, or pick another route (hosted DB, reset via pg_hba). Approve downloading a public payload corpus. Decide: VM hypervisor (Q6), guest OS (Q7), GitHub remote (Q8), deadline (Q1), GeoIP (Q3), design doc (Q5). Say if I should commit. |
| Warnings | README claims (25 tests, 5 scenarios) are still unverified. Never evaluate or tune on `eval/data/splits/test.jsonl` before the final run (use `--final` only then). Lab results are event-level only, from rules the author wrote. `backend/.venv` is a Linux venv: use `backend\.venv-win`. Windows Application Control blocks some installers: do not try to bypass it. Live attacks only in the isolated VM against the demo bank. |

---

## 1. Current stage

| Field | Value |
|---|---|
| Current phase | **P0 Baseline and hygiene** (blocked); P1 and P2 advanced in parallel without a database |
| Current step | 0.1 Windows toolchain: Python, Node, venv and packages done; PostgreSQL installed but unusable |
| Status | PostgreSQL fixed (I5). P0 0.1 to 0.5 done; P1 and P2 largely done |
| Next action | Resolve PostgreSQL, run `setup.ps1`, then `.\tasks.ps1 test` and `.\tasks.ps1 sim` to record the real baseline |
| Blocked? | No. Remaining P0 steps need a GitHub remote (0.7) and commit approval (0.8) |

---

## 2. Phase status

Status values: Not started, In progress, Blocked, Done, Skipped (give a reason).

| Phase | Priority | Status | Started | Finished | Notes |
|---|---|---|---|---|---|
| P0 Baseline and hygiene | M | In progress | 2026-12-26 | | 0.1 to 0.6 done and re-verified on 2026-12-26 (setup, test, eval, lab, frontend lint and build, start/stop, sim). Left: 0.7 CI run (needs GitHub remote), 0.8 tag `baseline-v0` (needs commit approval) |
| P1 Evaluation foundation | M | In progress | 2026-12-26 | | Corpus, split, runner, baseline done (270 author-written samples). Public corpus and test freeze pending. |
| P2 Event-level red-team lab | M | In progress | 2026-12-26 | | Generator, clock, benign model, offline replay, coverage done. Live replay and DB reset untested (need PostgreSQL). Single seed so far. |
| P2b Demo bank and live red team (VM) | M for live tests | Not started | | | Vulnerable demo bank (own FastAPI app and DB), attack scripts, `deploy/linux` and `deploy/windows` setup scripts, no Docker. Runs in an isolated VM. After P2, before P3. |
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
- [~] 2026-12-26: P0.5, P0.6, P0.7 drafted, uncommitted and not run: hygiene checked (`backend/.env` is git-ignored and untracked, only `.env.example` is tracked), `Makefile`, `.github/workflows/ci.yml`, `.venv-win/` added to `.gitignore`.
- [x] 2026-12-26: Read the 5 `scripts/sim_*.py`: they only send HTTP to 127.0.0.1:8000, with no `subprocess`, sockets or file deletion.

*(Add one line per finished step: `P2.5 [date]: what was done, result file or commit.`)*

---

## 4. Issues faced

| ID | Date | Phase | Issue | Impact | Status | Resolution |
|---|---|---|---|---|---|---|
| I1 | 2026-12-26 | P0 | Windows shell has only the Microsoft Store `python` stub, and no `psql` or `node` | Cannot run tests or the app on Windows yet | Open | Install via winget (see I3) |
| I2 | 2026-12-26 | P0 | `backend/.venv` is a Linux venv created in WSL (`/home/alok/Project`) | Unusable on Windows | Workaround | New venv at `backend\.venv-win` (git-ignored) |
| I3 | 2026-12-26 | P0 | `winget install Python.Python.3.12` was blocked by auto mode | 0.1 blocked | Open | Needs user approval, or the user installs it |
| I5 | 2026-12-26 | P0 | Silent winget install of PostgreSQL set an unknown superuser password (server on port 5433, listening on 0.0.0.0); Windows blocks uninstall; PowerShell execution policy blocks scripts | Could not use the system server | Resolved | `deploy/windows/pg-local.ps1` creates a private cluster in `.pgdata` on 127.0.0.1:5440 with a generated password (git-ignored); `backend/.env` uses port 5440. Run scripts with `powershell -ExecutionPolicy Bypass -File`. The old system server is unused; stop its service to close the 0.0.0.0 exposure |
| I8 | 2026-12-26 | P0 | `seed.py` and `app/models/__init__.py` never registered `BlockedIP`, so a fresh DB lacked `blocked_ips` (3 IPS/privilege tests failed) | README test claim only true on an older DB | Resolved | Exported `BlockedIP`, imported in `seed.py`; 25/25 pass |
| I6 | 2026-12-26 | P2 | Scanner-fuzzing rule (`NETWORK_RECON_FUZZING`) uses `datetime.now()`, so it cannot fire on simulated timestamps | That rule is not testable in the lab | Open | Fix in P3 or P6 (use `event.timestamp`); noted in `lab/README.md` |
| I7 | 2026-12-26 | P2 | Original scenario C (privilege abuse) produces no detection: `/api/v1/audit` is not in `ADMIN_RESOURCES` | README claim wrong | Open (confirmed 2026-12-26: 0 detections on a clean DB) | Fix the rule or the scenario in P3 |
| I9 | 2026-12-26 | P0 | Simulation harness prints SUCCESS regardless; only scenario E asserts. Counts also accumulate across runs and pytest. `requests` was missing from requirements | A to D cannot fail | Partly fixed (`requests` added) | Add assertions and a clean-DB reset to the harness (P6) |
| I10 | 2026-12-26 | P0 | P0 re-check found: `setup.ps1` required `psql` on PATH (not set by the installer) and never seeded the DB; CI never seeded the DB; `npm audit` reports 3 vulnerabilities (axios, follow-redirects, vite: 2 high, 1 critical) | Fresh clone and CI would fail; frontend deps vulnerable | Setup and CI fixed; npm Open | Update frontend deps in P6 and re-run `npm audit` |
| I4 | 2026-12-26 | P0 | `scripts/start_*.sh` bound `0.0.0.0` and hard-coded `/home/alok/Project` | Exposed the API on the network; not portable | Workaround (2026-12-26: scripts now use repo-relative paths and bind 127.0.0.1, via `scripts/_common.sh`; untested) | Replace with `deploy/` scripts bound to 127.0.0.1 (P2b) |

Status values: Open, Workaround, Resolved.

---

## 5. Needs to be addressed

### Known gaps
"Checked" means confirmed by reading the code. "Reported" means taken from the README or the review, not run.

| ID | Gap | Source | Phase | Priority |
|---|---|---|---|---|
| G1 | Tests and simulations not run in this environment | Reported | P0 | High |
| G2 | No CI, no frozen dependencies | Checked (no workflow files in repo) | P0 | High |
| G3 | No labeled data or detection metrics | Checked | P1 | High |
| G4 | Detectors are independent, with no correlation across events | Checked | P4 | High |
| G5 | Regex rules likely bypassable by encoding | Reported (not tested) | P3 | High |
| G6 | Risk is per event. Weights 40/25/20/15 and thresholds 60/85 are unjustified | Checked | P5 | High |
| G7 | `/events` ingestion has no authentication dependency | Checked | P6 | High |
| G8 | `X-Forwarded-For` first value is trusted unconditionally | Checked | P6 | High |
| G9 | Docstring says detection runs asynchronously, but it runs inline | Checked | P6 | Low |
| G10 | No banking API, so the lab can only generate events. **Addressed by P2b** (demo bank as live target) | Checked | P2 (state limitation), P2b | Medium |
| G11 | IPS blacklist is in memory only | Reported | P6 / extras | Medium |
| G12 | NIST mapping uses CSF 1.1 names (`PR.AC`) | Reported | P6 | Medium |
| G13 | Audit log described as "immutable" | Reported | P6 / X2 | Medium |
| G14 | No benchmarks (throughput, latency) | Checked | P8 | Medium |
| G15 | Limitations and threats to validity not documented | Checked | P9 | Medium |
| G16 | No setup scripts for a fresh VM (one clone, one script, then run) | Checked | P2b | High |
| G17 | Old `.sh` scripts hard-code `/home/alok/Project` and assume WSL | Checked | P2b | Medium |

### Open questions
| ID | Question | Needed by | Decision |
|---|---|---|---|
| Q1 | Submission deadline? It decides whether P6, P7 and extras fit. | Now | |
| Q2 | Will a thin demo bank API be added later to make the lab a true red team? | After P4 | **Decided 2026-12-26: yes, add a bank system (P2b).** |
| Q3 | Which GeoIP source for impossible travel (offline GeoLite2 license terms)? | P3 start | |
| Q4 | Which RBI direction applies, and what do its SOC rules say? | P6 | |
| Q5 | Is the design document for temporal correlation available to base P4 on? | P4 start | |
| Q6 | Which hypervisor for the attack VM? Windows 11 Home has no Hyper-V, so VMware Workstation or VirtualBox. | P2b start | |
| Q7 | Guest OS in the VM? Ubuntu 24.04 is recommended (scripts primary); Windows scripts are secondary. | P2b start | Undecided |
| Q8 | GitHub remote URL and public or private repo? Push only after the user approves. | P2b end | |

---

## 6. Metrics tracker (fill in as phases complete)

| Metric | Baseline | Latest | Target |
|---|---|---|---|
| pytest passed / total | ? / 25 | 25 / 25 (2026-12-26, after I8 fix) | 25 / 25 |
| Simulation scenarios passing | ? / 5 | 4 / 5 produce a detection; C gives 0 (2026-12-26, clean DB) | 5 / 5 |
| SQLi recall / FPR (train+val, plain; test not yet run) | 0.750 / 0.155 | | |
| Command injection recall / FPR (train+val, plain) | 1.000 / 0.031 | | |
| Path traversal recall / FPR (train+val, plain) | 1.000 / 0.000 | | |
| Evasion recall, any rule (train+val, 27 samples) | 0.259 | | |
| Lab: campaign events detected, fast / normal / low-and-slow (seed 1) | C1 75/35/35%, C2 100/100/100%, C3 12/0/0%, C4 0/0/0%, C5 0/0/0%, C6 0/0/0% | | |
| Alerts per incident (no correlation) | 1.0 (89 detections gave 89 incidents, fast run) | | |
| Alerts per incident (with correlation) | | | |
| Chain precision / recall | | | |
| Low-and-slow detection rate (per-event) | | | |
| Low-and-slow detection rate (accumulated risk) | | | |
| Benign events flagged (fast / normal / slow, seed 1) | 25/990, 19/990, 19/990 (28% of hard negatives flagged) | | |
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

---

## 8. Session log

| Date | Phase and steps | What was done | Time spent |
|---|---|---|---|
| 2026-12-26 | Planning | Review, research, plan v2 with event-level lab | |
| 2026-12-26 | P0 0.1 to 0.5 | Private PostgreSQL cluster (`pg-local.ps1`), fixed missing `blocked_ips` table (25/25 tests), ran simulations on a clean DB, froze dependencies, added demo-credential wording. | |
| 2026-12-26 | P0 (blocked), P1, P2 | Windows toolchain installed (Python 3.12, Node, PostgreSQL 16 with unknown password), P1 corpus and baseline, P2 lab with offline replay and coverage at three speeds, docs and scripts moved to Windows-first. 20 lab and eval tests pass. Nothing committed. | |
| 2026-12-26 | P1 (mostly) | Built eval corpus, split, runner, tests; measured baseline on train+val | |
| 2026-12-26 | P0 (partial), scope change | Drafted Makefile, CI, `.gitignore`; found Windows has no Python, Postgres or Node; moved to Windows-native; added the demo bank and P2b; revised this tracker. Nothing run yet. | |
