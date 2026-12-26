# BankShield Improvement: Progress Tracker (v2)

> Update this file at the end of every working session.
> Plan: [PLAN.md](PLAN.md) | Order: [ROADMAP.md](ROADMAP.md) | Sources: [RESEARCH_AND_ADDONS.md](RESEARCH_AND_ADDONS.md)

**Last updated:** 2026-12-26
**Overall progress:** 4 of 11 phases done (P0, P1, P2, P2b). **P3 in progress: 6 of 9 steps done (3.1 to 3.6).**

---

## 0. Next session brief

> Rewritten at the end of every session. **To save tokens, read only this section, then start.** Look up other sections by ID (G20, I11) with a search. In `ROADMAP.md`, read only the P3 checklist.

**State:** P0, P1, P2, P2b done. P3: 3.1 to 3.6 done. 3.1 to 3.4 are pushed (`3d71da3`, CI green). 3.5 and 3.6 are finished and tested but **uncommitted**.

**The user asked for all four steps below in the next session, in this order:**

1. **Commit and push 3.5 and 3.6** (approved for this step). Review `git status` first, include every file it lists, then check CI with `gh run list`. The user has not said whether 3.7 to 3.9 should be committed too: ask at the end.
2. **3.7 Structuring rule** (T1657, impact): count and total of transfers just under the 10,000 limit in a window, and mule fan-in (many senders, one destination).
   - Event: `funds_transferred`, `metadata` = `amount`, `source_account`, `destination_account`. Ordinary lab transfers are log-normal (median about 400, capped at 9,000), so some are large.
   - **C4 is held out.** Do not open `C4_structuring.yaml` or `run_c4` in `attacks/campaigns.py`, and do not run C4. Set thresholds from the 10,000 limit and a **new development campaign** only.
   - Adding a YAML file to `lab/scenarios` puts it into the development stream and changes its benign traffic, so results stop being comparable with `multiseed_baseline`. Suggested: run the new campaign as its own group in `lab/multiseed.py`, the way held-out campaigns are.
3. **3.8 Insider bulk-access rule** (T1530, collection), measured on C6 (a development campaign, tuning allowed).
   - C6: `analyst` makes 30 `data_access` reads about 15 s apart, 200 to 900 `records` each, then one `data_export` of 12,000. Ordinary analyst reads have 1 to 19 records.
   - The demo bank's `data_access` events carry no `records` value, so also count distinct resources read.
4. **3.9 Re-run the P1 and P2 evaluations** (`eval.run_eval`, `eval.evasion`, `lab.multiseed`, 10 seeds) and record before and after. Leave C2, C4 and the test split for the final run (P8.6).

**How a rule is added:** new file in `backend/app/detection/rules/`, register it in `engine.py`, tag it in `attack_tags.py` (a test enforces this), and test it on in-memory SQLite. Copy the pattern from `rules/password_spraying.py` and `tests/test_password_spraying.py`.

**Commands** (repo root, Git Bash; run the suites in parallel, about 30 s in total):
- `PY=backend/.venv-win/Scripts/python`
- Backend: `cd backend && .venv-win/Scripts/python -m pytest tests -q` (131 pass; needs PostgreSQL: `powershell -NoProfile -ExecutionPolicy Bypass -File ./deploy/windows/pg-local.ps1 start`)
- Others: `$PY -m pytest <lab|eval|demobank|attacks>/tests -q` (110 pass in total)
- Lab: `$PY -m lab.multiseed --name <name> --workers 4`. Eval: `$PY -m eval.run_eval` and `$PY -m eval.evasion` print only, unless `--out` is given. Never overwrite `baseline.json`.

**Latest results (development data, event-level lab):** C3 59.6/59.6/20.4% of events (fast/normal/slow), distant login in C5 caught in 10/3/0 of 10 runs, C6 0%. Benign flagged 27 of 23,553, all real users logging in after an attacker. Files: `lab/results/multiseed_p35_p36.md`, `eval/results/p3_normalized.json`, `evasion_*.json`.

**Decision for the user:** command injection recall on public payloads is only 0.08 (G20) and no step covers it. Suggest adding a step before 3.9.

**Rules that always apply:** the repo is public (no passwords or tokens in files). Never evaluate `eval/data/splits/test.jsonl` before the final run. Live attacks only in the VM against the demo bank. State that lab results are event-level and that the author wrote both the attacks and the rules. Do not bypass Windows Application Control.

**VM, only if needed:** `BankShield-Lab` (VirtualBox, BIOS firmware, snapshot `clean-setup`, user `ubuntu`, SSH on 127.0.0.1:2222). Access scripts and key are in `C:\Users\Alok Mevawala\bankshield-vmtools\`. The P3 rules have not been run in it. Live results from 2b.8: `attacks/results/live_vs_event.md`.

---

## 1. Current stage

| Field | Value |
|---|---|
| Current phase | **P3 Detections and hardening**. P0, P1, P2 and P2b are done |
| Current step | 3.1 to 3.6 done. Next: 3.7 |
| Status | P0/P1/P2 done; P2b 2b.1-2b.8 done. Live rehearsal ran in the VM (6 campaigns); `attacks/results/live_vs_event.md` produced. P3.1 to 3.4 pushed, 3.5 and 3.6 done but uncommitted. Backend 131/131, lab/eval/demobank/attacks 110/110 (Windows) |
| Next action | Build 3.7 (structuring). |
| Blocked? | No |

---

## 2. Phase status

Status values: Not started, In progress, Blocked, Done, Skipped (give a reason).

| Phase | Priority | Status | Started | Finished | Notes |
|---|---|---|---|---|---|
| P0 Baseline and hygiene | M | Done | 2026-12-26 | 2026-12-26 | 0.1 to 0.8 done; 0.1 to 0.6 re-verified on 2026-12-26 (setup, test, eval, lab, frontend lint and build, start/stop, sim). Exit check passed: fresh clone on Windows (after the I12 fix) and CI on Linux |
| P1 Evaluation foundation | M | Done | 2026-12-26 | 2026-12-26 | 806 samples (270 author-written, 536 public), frozen split, runner with author vs public breakdown, baseline on train+val. Gaps: benign set is author-written only (G18). |
| P2 Event-level red-team lab | M | Done | 2026-12-26 | 2026-12-26 | Generator, clock, benign model, offline and live replay (identical results), live DB reset, coverage done. 10-seed baseline with intervals; C2 and C4 held out. |
| P2b Demo bank and live red team (VM) | M for live tests | Done | 2026-12-26 | 2026-12-26 | Vulnerable demo bank, attack scripts, one-clone `deploy/linux`+`deploy/windows` (no Docker), and 2b.8 fresh-VM live rehearsal: 6 campaigns over real sockets in an Ubuntu VM, detections match the event-level lab (`attacks/results/live_vs_event.md`). Cleared I16. |
| P3 Detections and hardening | M | In progress | 2026-12-26 | | 3.1 to 3.6 done: normalizer, evasion suite, tightened patterns, ATT&CK tags, impossible travel (small version), password spraying. Rules 3.7, 3.8 and the full re-run (3.9) remain. |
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

- [x] 2026-12-26: P2b.8 done. Fresh Ubuntu Server 24.04 VirtualBox VM (`BankShield-Lab`, BIOS, NAT 2222->22 + host-only, snapshot `clean-setup`); `git clone` + `deploy/linux/setup.sh` + `start.sh`. Ran all 6 campaigns over **real sockets** against the demo bank via new `attacks/live_rehearsal.sh`, correlated detections with new `attacks/correlate.py` (host unit-tested). Result `attacks/results/live_vs_event.md`: C1 3/6 steps (recon/brute-force/priv-abuse), C2 4/5 (SQLi/cmd-inj/traversal/scanner), C3 1/2 (brute-force, matches lab 50%), C4/C5/C6 0 (match lab 0% — no rule yet). **Clears I16.** Fixed I19 (PG socket dir) in `deploy/linux/setup.sh`.

- [x] 2026-12-26: P3.1 to P3.4 done. Payloads that a rule catches undisguised no longer escape when disguised with a decodable trick (pooled escape rate: SQLi 48.7% to 0.1%, command injection 87.0% to 1.6%, path 77.0% to 0.2%, scanner 50% to 0%). Wiring the normalizer in raised false positives on URL-encoded ordinary text from 3/97 to 18/97, the same as plain text; tightening the SQL and command patterns brought both to 1/97 and lost 6 SQLi true positives and 11 any-rule ones. Tricks that need evaluation still work (escape 38% to 100%). Rules cost 0.15 ms per event, up from 0.03. Lab campaign coverage unchanged (3 seeds, 3 speeds, development set).

- [x] 2026-12-26: P3.6 done. Two rules: `PASSWORD_SPRAYING_SUSPECTED` (T1110.003, 5 or more users failing from one IP in 24 h) and `DISTRIBUTED_LOGIN_GUESSING` (T1110, 5 or more IPs failing for one user). Users who log in from the address are not counted. C3 events detected, 10 seeds: fast 20.6% to 59.6%, normal 0% to 59.6%, low-and-slow 0% to 20.4%; at least one alert in 10/10 runs at every speed. No benign event flagged (0 of 23,553), other campaigns unchanged. The successful login after the spray is still not detected.

- [x] 2026-12-26: P3.5 done, small version. `IMPOSSIBLE_TRAVEL` (T1078): a login more than 500 km from the user's previous one, faster than 900 km/h. Locations are made up. The distant login in C5 is detected in 10/10 runs fast, 3/10 normal, 0/10 low-and-slow; the slower profiles leave 8 hours or more, which is enough time to fly, so missing them is correct. The transfer that follows is still missed. The rule also catches some attacker logins in C1 and C3, only because the table places every attacker range abroad. 27 of 23,553 benign events flagged (0.1%), all of them the real user logging in after the attacker.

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
| I16 | 2026-12-26 | P2b | Auto mode blocked launching BankShield + demo bank together to run live attacks over real sockets (flagged as destructive) | The real-socket live run is unverified this session; in-process end-to-end test still passes | Resolved 2026-12-26 | Ran all 6 campaigns over real sockets in the isolated VM (2b.8). Detections match the event-level lab; see `attacks/results/live_vs_event.md` |
| I17 | 2026-12-26 | P2b | VirtualBox VM with EFI firmware hung at the VirtualBox logo after install (no bootloader found) | First Ubuntu install never booted; SSH never came up | Resolved 2026-12-26 | Recreated the VM with **legacy BIOS** firmware (fresh disk) and reinstalled; boots cleanly. Use BIOS for VBox+Ubuntu VMs |
| I18 | 2026-12-26 | P2b | VBox unattended install does not install `openssh-server` in the final system (only the installer has sshd) | Host could reach port 2222 but got connection aborts; no SSH into the VM | Resolved 2026-12-26 | Installed it from the VM console (`apt-get install -y openssh-server`). For the user's own VM, tick "Install OpenSSH server" in the installer |
| I19 | 2026-12-26 | P2b | On Ubuntu the private `.pgdata` cluster failed to start: `could not create lock file /var/run/postgresql/.s.PGSQL.5440.lock: Permission denied` (Debian defaults the socket dir to a root-owned path) | `deploy/linux/setup.sh` aborted at the cluster start | Resolved 2026-12-26 | `setup.sh` now appends `unix_socket_directories = '<PG_DATA>'` to postgresql.conf |
| I20 | 2026-12-26 | P2b | `attacks/live_rehearsal.sh` preflight grepped `'"vulnerable"'` but the health JSON is `"warning":"intentionally vulnerable"`, so the check failed | Rehearsal aborted before any attack (cosmetic; attack code checks vulnerability itself) | Resolved 2026-12-26 | Grep changed to `vulnerable` |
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
| G5 | ~~Regex rules bypassable by encoding~~ Confirmed and fixed for decodable tricks 2026-12-26 (3.1 to 3.3). Still open for tricks that need evaluation: string concatenation, `CHAR()`, shell variables and wildcards, more than 5 encoding layers | Checked | P3, P9 (limitation) | Medium |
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
| G20 | Command injection recall on public payloads is 0.08 even after normalization: the patterns list about a dozen commands and miss `echo`, `/usr/bin/id`, `ping`, `dir`, `system()`. Public path (0.32) and SQLi (0.59) recall have the same cause | Checked | P3 (not in a step yet) | High |
| G21 | The false-positive gain is partly in-sample. The patterns were tightened on the train benign text (16 to 0 of 73), and the lab draws its hard negatives from that same text, so its 0 flagged is not independent. Validation went from 2 to 1 of 24. Quote only validation, the final test run or public benign data (G18) as evidence | Checked | P8 / P9 | High |
| G22 | While building P3 the author-written payload list in `eval/build_corpus.py` was read, and it contains samples that later went to the test split. The test split was not opened or evaluated, and patterns were tuned on train errors only | Checked | P9 (threat to validity) | Low |
| G23 | The spraying rule counts users per address, so five customers behind one shared address who fail and never log in within 24 h raise a false alert. In the lab every customer has their own IP, so its zero false positives do not cover this | Checked | P8 / P9 | Medium |
| G24 | A spray that uses each address for fewer than 5 users is missed by design. Detecting it needs evidence accumulated across addresses | Checked | P5 (RQ2), P8 adaptive attacker | Medium |
| G25 | During a fast spray, the brute-force and spraying rules can both fire on one failed login, and every alert opens its own incident | Checked | P4 | Medium |
| G26 | Impossible travel uses made-up locations, with every attacker range far from every customer. It shows the logic works and says nothing about accuracy with real GeoIP, VPN users or travellers, and its extra C1 and C3 detections follow from that placement | Checked | P9 (limitation) | Medium |
| G27 | In campaign C5 the attack events carry a `geo` value and benign events do not, so a rule reading it would see the label. The rule ignores it (tested) | Checked | P9 (threat to validity) | Low |

### Open questions
| ID | Question | Needed by | Decision |
|---|---|---|---|
| Q1 | Submission deadline? It decides whether P6, P7 and extras fit. | Now | |
| Q2 | Will a thin demo bank API be added later to make the lab a true red team? | After P4 | **Decided 2026-12-26: yes, add a bank system (P2b).** |
| Q3 | Which GeoIP source for impossible travel (offline GeoLite2 license terms)? | P3 start | **Decided 2026-12-26: none.** Small version with a made-up location table. |
| Q4 | Which RBI direction applies, and what do its SOC rules say? | P6 | |
| Q5 | Is the design document for temporal correlation available to base P4 on? | P4 start | |
| Q6 | Which hypervisor for the attack VM? Windows 11 Home has no Hyper-V, so VMware Workstation or VirtualBox. | P2b start | **Decided 2026-12-26: VirtualBox** (7.2.6 already installed). |
| Q7 | Guest OS in the VM? | P2b start | **Decided 2026-12-26: a new Ubuntu Server 24.04 LTS 64-bit VM.** No desktop, so the console is opened from the host browser through an SSH tunnel. |
| Q8 | GitHub remote URL and public or private repo? Push only after the user approves. | P2b end | **Decided 2026-12-26: `origin` = `alokmevawala-git/bankShield`, stays public.** |

---

## 6. Metrics tracker (fill in as phases complete)

| Metric | Baseline | Latest | Target |
|---|---|---|---|
| pytest passed / total | ? / 25 | 131 / 131 (2026-12-26, after P3.5 and P3.6); repo-root tests 110 / 110 | all |
| Simulation scenarios passing | ? / 5 | 4 / 5 produce a detection; C gives 0 (2026-12-26, clean DB) | 5 / 5 |
| SQLi recall / FPR (train+val, all; test not yet run) | 0.750 / 0.155 (author only, 270 samples) | P3.3: 0.616 (author 0.775, public 0.589) / 0.010. Before: 0.594 / 0.155 | |
| Command injection recall / FPR (train+val, all) | 1.000 plain, author only / 0.031 | P3.3: 0.277 (author 0.914, public 0.080) / 0.000. Before: 0.257 / 0.031 | |
| Path traversal recall / FPR (train+val, all) | 1.000 plain, author only / 0.000 | P3.3: 0.505 (author 1.000, public 0.319) / 0.000. Before: 0.444 / 0.000 | |
| Evasion recall, any rule (train+val) | 0.259 (27 samples) | P3.3: 0.607 (56 samples). Before: 0.411 | |
| Lab: campaign events detected, fast / normal / low-and-slow (seed 1) | C1 75/35/35%, C2 100/100/100%, C3 12/0/0%, C4 0/0/0%, C5 0/0/0%, C6 0/0/0% | 10 seeds, mean (95% CI): C1 75/35/35%, C3 20.6 (16.6 to 24.6)/0/0%, C5 and C6 0/0/0%; held out: C2 100/100/100%, C4 0/0/0%. No CI means every seed gave the same value. After P3.6: C3 59.6 (58.7 to 60.6)/59.6 (58.7 to 60.6)/20.4 (16.6 to 24.1)%. After P3.5: C5 25.0/7.5 (0.0 to 16.1)/0% | |
| Alerts per incident (no correlation) | 1.0 (89 detections gave 89 incidents, fast run; identical live on PostgreSQL and offline on SQLite) | | |
| Alerts per incident (with correlation) | | | |
| Chain precision / recall | | | |
| Low-and-slow detection rate (per-event) | | | |
| Low-and-slow detection rate (accumulated risk) | | | |
| Benign events flagged (fast / normal / slow, seed 1) | 25/990, 19/990, 19/990 (28% of hard negatives flagged) | 10 seeds, development stream: 2.5% (2.1 to 2.9), 2.2% (1.7 to 2.7), 2.2% (1.9 to 2.5); hard negatives 23% to 24%. After P3.6: 0% at every speed, partly in-sample (G21) | |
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
| 2026-12-26 | Impossible travel is built as a small version without a GeoIP database. | User choice. The lab uses documentation addresses, which have no real location, so a real database could not place them. |
| 2026-12-26 | Impossible-travel confidence is 0.75, which keeps its highest possible risk score (83.75) under the auto-quarantine limit of 85. | The rule also fires on the real user's address when they log in after an attacker, and that address must not be blocked. |
| 2026-12-26 | Spraying rule uses a 24 h window and 5 users per address. | Compared on C3 in `lab/results/spraying_thresholds.md`. 3 users or 72 h detects more, but would alert on a few customers behind one shared address who forget their passwords. |
| 2026-12-26 | P3.3 is measured on train+val, not on the test split as the P3 text in PLAN.md says. | The test split stays frozen until the final run (P8.6). |
| 2026-12-26 | Rules match the raw text first, then the normalized views. | Normalization can then only add detections, never hide one. |
| 2026-12-26 | Path traversal is tagged collection / T1005, not T1083 as in campaign C2. | In ATT&CK, T1083 belongs to discovery. C2 is frozen, so its label stays; its tactic (collection) is the same. |
| 2026-12-26 | The attack VM uses legacy **BIOS** firmware (not EFI), and the installer must install OpenSSH server. | VirtualBox + Ubuntu with EFI hung at the firmware logo (I17); the VBox unattended installer omits sshd (I18). BIOS boots reliably. |
| 2026-12-26 | 2b.8 live attacker source IPs are loopback `127.0.0.2-4` (never `.1`). | `.1` is how the demo bank delivers events to BankShield; keeping it out of the attack pool means an IPS block can never cut the event feed. Single-host lab, so geo/impossible-travel (C5) can't map these to locations — a documented live limitation. |

---

## 8. Session log

| Date | Phase and steps | What was done | Time spent |
|---|---|---|---|
| 2026-12-26 | Handoff | Next-session brief rewritten and shortened. Older briefs removed (they are in git history). | |
| 2026-12-26 | P3 3.5 | Impossible-travel rule with made-up locations, 10 tests, 10-seed lab run. Q3 closed. Uncommitted. | |
| 2026-12-26 | P3 3.6 | Pushed 3.1 to 3.4 (`3d71da3`, CI green). Password-spraying rule with 10 tests, threshold comparison, 10-seed lab run. Uncommitted. | |
| 2026-12-26 | P2b 2b.8 push, P3 3.1 to 3.4 | Pushed 2b.8 (`1bde810`, CI green). Normalizer, evasion suite, tightened patterns, ATT&CK tags, 79 new backend tests. `tasks.ps1 eval` and `make eval` no longer overwrite `baseline.json`. | |
| 2026-12-26 | P2b 2b.8 | Built the Ubuntu VM (fixed EFI boot I17 -> BIOS; added openssh-server I18), ran `deploy/linux/setup.sh` (fixed PG socket-dir I19), snapshot `clean-setup`, `start.sh`. Wrote + host-unit-tested `attacks/correlate.py` and `attacks/live_rehearsal.sh` (fixed grep I20). Ran all 6 campaigns over real sockets -> `attacks/results/live_vs_event.md`; detections match the event-level lab. Cleared I16. Showed the live dashboard via SSH tunnel. Committed and pushed in the next session. | |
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
