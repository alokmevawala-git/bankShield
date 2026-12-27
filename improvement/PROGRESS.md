# BankShield Improvement: Progress Tracker (v2)

> Update this file at the end of every working session.
> Plan: [PLAN.md](PLAN.md) | Order: [ROADMAP.md](ROADMAP.md) | Sources: [RESEARCH_AND_ADDONS.md](RESEARCH_AND_ADDONS.md)

**Last updated:** 2026-12-28
**Overall progress:** 10 of 11 phases done (P0 to P8 with P2b). Only P9 is left.

---

## 0. Next session brief

> Rewritten at the end of every session. **To save tokens, read only this section, then start.** Look up other sections by ID (G20, I11) with a search. In `ROADMAP.md`, read only the checklist of the current phase.

**State (2026-12-28):** P0 to **P8 are done**. P7 (analyst console) was finished on 2026-12-27. Left: P9 (thesis and delivery). Nothing is half-finished. Everything up to `47779a1` (P7, P8, G18, G69, G70, G73) is pushed (2026-12-28), GitHub checks green.

**Results of P8** (event-level lab; the author wrote the attacks and the rules):

| Step | Result | File |
|---|---|---|
| 8.1 | Re-run with 10 seeds on the frozen code: identical to the stored results | `lab/results/risk.*`, `correlation.*`, `multiseed_p8.*` |
| 8.2 | Attackers who stay just under every limit: alerts alone find 62/42/20% of the attacks (fast, normal, low-and-slow; without adapting 100/100/80%), with accumulated risk 86/62/40%. Changing addresses: 96/96/62%, with risk 96/96/82%. Disguised payloads cost alerts, but no whole attack was missed | `p8_adaptive.md` |
| 8.2 | Correlation helps against changing addresses (F1 +24 to +59 points over grouping by address). **Tactic order does harm** when the steps are reversed (4.8 to 9.7 points, G34) | `p8_adaptive.md` |
| 8.3 | **RQ1: no difference** between the engine and grouping by source address (-0.2 points, p 0.83). RQ2: +17.5 points against alerts alone (p 0.006), +3.0 against a simple count (p 0.008) | `p8_significance.md` |
| 8.4 | Sweep of the ticket limit and precision-recall, two charts. The limit was not changed | `p8_sweep.md`, `.svg`, `p8_precision_recall.svg` |
| 8.5 | 41 events per second with 1 sender, 58 with 4; p95 78 and 210 ms. The block check costs about 0.7 ms per request, no more with 10,000 addresses. No slowdown up to 12,000 events, audit log intact | `p8_load.md` |
| 8.6 | Held-out C2 and C4: both found in 10 of 10 runs at every speed with risk; alerts alone miss C4 at low-and-slow. No false ticket | `p8_held_out.md`, `multiseed_p8_final.md` |
| 8.6 | Test split: 68.4% of 136 attack texts found (60.2 to 75.6), public ones 61.8% (52.5 to 70.4), 1 of 25 ordinary texts flagged | `eval/results/p8_final_test.json` |
| 8.7 | Version 2 of the correlation rules, beside version 1. New held-out attacks, one run: F1 93.1 / 96.8 / 93.0% against 64.1 / 59.6 / 77.6% for version 1 (fast, normal, low-and-slow), +27.2 points (p 0.008), and +36.9 over grouping by address. Known attacks: +12.1 | `p8_correlation_v2_final.md`, `_develop.md` |

**The final run is used up.** Do not run C2, C4 or the test split again after a change to the rules, and do not tune on what they showed.
The run of 8.7 on H1 to H6 is used up too: do not change version 2 because of it and run it again.

**Done on 2026-12-28, all three with data by other people:**
- **(A) False alarms on public web traffic:** 43 per 10,000 ordinary requests, nearly all from the SQL rule. `WEB_FALSE_ALARMS.md`. No rule changed (G71 is a possible change).
- **(B) Grouping of recorded attacks (AIT-ADS):** with the machine as an option, F1 69% against 50% for the best simple method of the plan, better on all six unseen scenarios (p 0.031). Without the option 27 to 30%. `AIT_ADS_FIT.md`, `eval/results/ait_ads_final.md`. **This final run is used up:** do not tune the option on the six scenarios.
- **(C) Order of alerts by risk (AIT-ADS), against a published method (G73):** AUROC 98.9% with machines against 89.0%, +10.0 points (-0.3 to +20.2), better on 5 of 6. **Not statistically significant (p 0.094): never call it a proven win.** The simple rule "routine alerts last, then rule level" reaches 97.6%, rarity alone 96.6%, our score without machines 53.1%. `AIT_ADS_RISK.md`, `eval/results/ait_ads_risk_final.md`. **This final run is used up too:** nothing is tuned or run again.

**Start here in the morning:** ask the user one question: should version 2 of the grouping rules be the default of the running system (`CORRELATION_VERSION`)? Version 2 reached 93 to 97% against 60 to 78% on new lab attacks; version 1 is the default so that the P8 results stay as they are. Change nothing without a yes. Files of the last session: notes, `eval/DATA_SOURCES.md` and `eval/results/ait_ads_risk_final.*`; no code. Useful first command: `git status`, `gh run list -L 2`.

**Next step after that:** the user chooses. The thesis (P9) waits until the user says so; do not bring it up. Candidates: MITRE F3 tags (small), RBI rules for mule accounts (large; read RBI's own text first). Ideas: `IMPROVEMENT_IDEAS.md`.

**For the jury (user's question, 2026-12-28):** these tests answer the main objection, "you wrote the attacks and the rules yourself". They are **numbers, not a live demo**: one slide with three small tables (43 false alarms per 10,000 real requests; grouping 69% against 50% on six foreign attacks; order of alerts 98.9% against 89.0%, marked "not significant, p 0.094", with the simple rule at 97.6% beside it), with the limits. The live demo stays: replay C1 and watch the attack appear as a chain on the Incidents page (command below, "Demo path").

**Computer:** 16 GB of memory, 12 cores. Long runs: measure the memory of one job first (I44).

The user allowed downloads that help (2026-12-28); say the size and the use first for large ones. Script: `eval/ait_ads_fit.py` (`counts` about 2 minutes, `try` about 9, nearly all of it version 1).

**Similar projects (search on 2026-12-28, descriptions only):** closest is `chaitanyashimpi05/siem_analyzer` (grouping by address or acting account within 2 hours); also MiniSiem, WARDEN-SIEM, two small bank-themed ones, `Commando-X/vuln-bank`. Commercial: Microsoft Sentinel Fusion, Elastic entity risk, Splunk RBA. So correlation and risk-based alerting are not new; the claim is a small, explainable system that links security events with transfers and was measured. Other ideas: Sigma rules, comparison with GAC (`0snap/graph_alert_correlation`) or SAGE.

**Later:** P9, see `ROADMAP.md`. **First, once on each computer:** run `seed.py` in `backend/` (new migration `0007`; it keeps the data, and the server refuses to start without it).

**P7 in short:** Incidents page: attack graph (`AttackGraph.jsx`), timeline, verdict "Real attack / False alarm" (`POST /incidents/{id}/verdict`, with an audit record). Overview: live charts from `GET /metrics/live`. Lab Results page: `GET /lab-results`, only the files listed in `lab_results.py`. Logic without React is in `frontend/src/lib` and tested by `npm test` (also in CI). **Demo path:** `python -m lab.run_campaigns --campaigns C1 --replay live --until-now --no-reset`, then open Incidents. **Limits:** precision counts only incidents that somebody judged, and one person's word; it is not the precision of the lab. Alerts in the charts count at the time of their event.

Version 1 of the correlation rules is the default; `CORRELATION_VERSION=2` in `backend/.env` switches version 2 on. Open: the user decides which one the running system uses. G66 (limit for senders) stays a limitation.

**The user must decide or do:** (1) choose the version of the correlation rules that the running system uses; (2) submission deadline (Q1; asked before, do not ask again); (3) done on 2026-12-28 in the VM: the block list and the changed setup script; (4) a login with a real phone app; (5) whether the SQL pattern of G71 is changed. `docs/jury-presentation.md` is not tracked and not ours: its slide 8 is outdated (the final test is done; the order of the steps does matter, in the wrong direction).

**New in P8, for later work:** `lab.multiseed.in_batches` instead of `max_tasks_per_child` (I37). New scripts stay out of `lab/*.py`, because `code_version()` hashes that folder. The load test needs the computer for itself (26 minutes).

**G45 in short:** each backend test run works in a schema of its own (`test_...`) on the local PostgreSQL server, with its own signing key and signature file; `backend/tests/conftest.py` sets this up before the app is imported and refuses connections to the real tables. Several runs can go on at once. Schemas of killed runs are dropped by the next run. CI fails if the tests leave rows. Limit: SQL that names `public.` itself is not refused locally; only the check in CI would notice it. Tests: `backend/tests/test_isolation.py`.
- **Old test rows are still in the local database**, mixed with rows of simulations. `deploy/windows/reset.ps1` clears all events, alerts, incidents and blocks (not only test rows) and also resets the demo bank; the audit log stays. Not run; the user decides.

**G49 in short:** `backend/app/audit/monitor.py` checks the log in a thread, `GET /api/v1/audit/status` gives managers the last result, `AuditAlarm.jsx` shows it on every page. `AUDIT_CHECK_MINUTES` (default 10). Design and limits: `docs/06`, Tamper Evidence. Tests: `backend/tests/test_audit_monitor.py`.

**G41 in short:** an address is spared from the automatic block if 5 or more people used it while logged in (`is_used_by_many` in `backend/app/correlation/entities.py`). Grouping of alerts and weak signals still count logins only, so RQ1 and RQ2 did not change. Reasons and numbers: `RISK_DESIGN.md`, Results. `lab/results/risk.*` and `risk_tuning.*` were re-run; the detection numbers in `risk_tuning.md` rose because of the older S3 fix, not because of G41.

**G58 in short** (built and tested 2026-12-27): with `DEMOBANK_BLOCKLIST=true` the demo bank refuses addresses that BankShield has blocked. Off by default. Code: `demobank/blocklist.py`, `install` in `demobank/events.py`, `GET /api/v1/ips/blocklist`. Design and limits: `docs/11`, Blocking at the bank. Tests: `demobank/tests/test_blocklist.py`, `test_end_to_end.py`, `backend/tests/test_ingest_auth.py`.
- Refused requests are reported as ordinary requests with `blocked_address`, so a customer blocked by mistake does not renew the block with wrong passwords or admin pages. Attack texts in them still raise alerts.
- **Done on 2026-12-28:** live attacks in the VM with and without the switch (`attacks/results/live_p7.md`): 28 of 81 password-spraying requests refused. Start the bank there with `DEMOBANK_BLOCKLIST=true bash deploy/linux/start.sh`.

**Work and ask questions in one session only** (user's wish, 2026-12-27). Side sessions report back and do not ask the user.

**Not tested yet:** `deploy/linux/setup.sh` was changed (two more steps: audit key, login key); run in the VM on 2026-12-28, works. No real phone app was tried; the codes were made with OpenSSL.

**6.8 in short:** the CI job `security` runs `bandit` (medium and high), `pip-audit` and `npm audit`; any finding fails it, also a flaw that becomes known later without a change by us. Two flaws without a fix are ignored with a reason (`docs/14`, section 8; G65). Fixed: `vite`, `axios`, `follow-redirects`, and I34. To run the scanners locally, install them in a venv outside the project.

**6.7 in short:** `docs/14-threat-model.md`, 45 threats with defence, test and what is open. New audit records: `DETECTION_RESOLVED`, `INCIDENT_NOTE_ADDED`, `ACCESS_DENIED`, `AUDIT_LOG_READ`, `AUDIT_LOG_CHECKED`. Tests: `backend/tests/test_audit_coverage.py`; it fails when a new request that changes something has no decision about its record.

**6.6 in short:** 27 controls of NIST CSF 2.0, PCI DSS v4.0.1 and RBI 2026, each supported, partly or not met, with what is missing. One list: `backend/app/services/grc_catalog.py`. Sources: `docs/13`. RBI replaced its rules on 2026-07-31, so do not cite the 2023 Master Direction for commercial banks. `seed.py` replaces the stored controls.

**6.5 in short:** attacks through the text and dates of events and logins. One event dated 2099 used to switch off automatic blocking for its address. Table and limits: `docs/05`, Untrusted Text and Dates. Tests: `backend/tests/test_poisoning.py`. Lab replays are byte-identical, so the P3 to P5 results stay valid.

**6.4 in short:** every login needs a password and a six-digit code, for all accounts, with no switch (user's decision). Access tokens last 15 minutes; refresh tokens work once. Design and limits: `docs/04`. Tests: `backend/tests/test_auth.py`.
- To act as a user in a test, use `session("analyst")` from `tests/conftest.py`. Since G45 the tests cannot reach the real accounts. Never log in with them in scripts: that would enrol them and lock the user out. The simulations use `scripts/console_session.py`.
- Migration `0006`. Other clones need `scripts/mfa.py key`, then `seed.py`; the server refuses the old public `SECRET_KEY`. Done on the local database on 2026-12-27; no account is enrolled yet.

**6.3 in short:** events are limited in size (64 KB), in their fields and in rate (100 per second per sender); the bank waits and resends on 429. Details: `docs/05`, Limits for event senders. Tests: `backend/tests/test_ingest_limits.py`. For the load test (P8.5) set `INGEST_RATE_PER_SECOND=0`.

**6.1 in short:** a crashing rule no longer stops the others or loses the event, and a database failure gives 503, keeps the block list, and unfinished events are analysed later. Policy, reasons and limits: `docs/12-failure-policy.md`. Tests: `backend/tests/test_failures.py`.
- New migration `0005`: other clones must run `seed.py` in `backend/` again, or the server does not start. The local database was upgraded on 2026-12-27.

**X2 in short:** rows are chained by hash at commit in `backend/app/models/audit.py`; after each commit a signed line goes to `audit-digests/` (git-ignored); the check is `app/audit/verify.py`, `GET /api/v1/audit/verify`, the Audit Trail page and `scripts/audit_log.py verify`. Design, limits and cost: `docs/06`, section "Tamper Evidence". Demo for the defence: `scripts/audit_tamper_demo.py`.
- The local database was upgraded on 2026-12-27 (1,696 older rows kept) and is intact. If the check ever reports a break, find out why before doing anything; `accept` only signs unsigned rows and refuses a broken log.
- Other clones need `scripts/audit_log.py key`, then `seed.py`, in this order.

**Results of P5** (development campaigns, event-level lab; the author wrote attacks, rules, signals and engine): `lab/results/risk.md`. Low-and-slow attacks found: 58.3% with alerts alone, 93.3% with a simple count, 96.9% with accumulated risk (re-run 2026-12-27; before the S3 fix 50.0, 85.0 and 88.6%, with the same gain). The gain comes from weak signals; chain context adds nothing. Design: `RISK_DESIGN.md`.

**Results of P4** (development campaigns, event-level lab; the author wrote attacks, rules and engine): `lab/results/correlation.md`. 7 to 10 alerts per incident at normal load, before 1. Clearly better than one incident per alert everywhere; clearly better than IP-only grouping only under crowded load at normal speed, and worse on C7 and at normal load low-and-slow (re-run 2026-12-27). Tactic order had no measurable effect. Design: `CORRELATION_DESIGN.md`.

**Results of P3** (development data, event-level lab; the author wrote both attacks and rules): `lab/results/p3_before_after.md`. C6 86.6/86.9/86.6% of events (fast/normal/slow), C7 70/70/0%, C3 60.2/60.1/20.4%, C5 25.0/7.5/0%. Benign flagged: 360 of 23,553 in the development stream (333 are the misused analyst account's own normal reads, G29) and 80 of 9,122 in C7 (all school fees, G28).

**Commands** (repo root, Git Bash; run the suites in parallel, about 45 s in total; two runs of the same file may overlap):
- `PY=backend/.venv-win/Scripts/python`
- Backend: `cd backend && .venv-win/Scripts/python -m pytest tests -q` (675 pass, about 50 s in five parts at once; does not touch your data; needs PostgreSQL: `powershell -NoProfile -ExecutionPolicy Bypass -File ./deploy/windows/pg-local.ps1 start`)
- Others: `$PY -m pytest <lab|eval|demobank|attacks>/tests -q` (207 pass in total, about 75 s in parallel)
- Lab: `$PY -m lab.multiseed --name <name> --workers 4`. C7 runs as its own stream, so the development stream stays comparable with the baseline; add later development campaigns to `SEPARATE` in `lab/holdout.py`. Never overwrite `baseline.json` or `multiseed_baseline.*`.

**Rules that always apply:** the repo is public (no passwords or tokens in files). C2, C4 and `eval/data/splits/test.jsonl` are only for the final run (P8.6). Live attacks only in the VM against the demo bank. State that lab results are event-level and that the author wrote both the attacks and the rules. Do not bypass Windows Application Control.

**VM, only if needed:** `BankShield-Lab` (VirtualBox, BIOS firmware, snapshot `clean-setup`, user `ubuntu`, SSH on 127.0.0.1:2222). Access scripts and key are in `C:\Users\Alok Mevawala\bankshield-vmtools\`. Newer snapshot `before-p7-test`; P7 is installed in `~/bankshield-p7`. During attacks cut the internet link (`VBoxManage controlvm BankShield-Lab setlinkstate1 off`) and use SSH on the host-only address (192.168.56.104 on 2026-12-28). Results: `live_vs_event.md` (before P3), `live_p7.md` (now).

---

## 1. Current stage

| Field | Value |
|---|---|
| Current phase | P7 finished on 2026-12-27. Only P9 (thesis and delivery) is left |
| Current step | None open |
| Status | Backend 675/675, lab/eval/demobank/attacks 207/207, console 7/7 (Windows, 2026-12-28, code of G73). The version before G69 also passed in the VM (Ubuntu) |
| Next action | See the next steps in section 0 |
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
| P3 Detections and hardening | M | Done | 2026-12-26 | 2026-12-26 | Normalizer, evasion suite, tightened patterns, ATT&CK tags, and rules for impossible travel (small version), password spraying, structuring, mule fan-in and insider bulk access. Before and after: `lab/results/p3_before_after.md`. |
| P4 Correlation engine | M | Done | 2026-12-26 | 2026-12-26 | Alerts are grouped into one incident per attack, with a chain API and database migrations. RQ1 table: `lab/results/correlation.md`. C2 and C4 not run (P8.6). |
| P5 Risk-based alerting | M | Done | 2026-12-26 | 2026-12-26 | Risk builds up per user, address and account from alerts and weak signals. RQ2 table: `lab/results/risk.md`. C2 and C4 not run (P8.6). |
| P6 Engineering hardening | R | Done | 2026-12-27 | 2026-12-27 | 6.1 to 6.8, plus G41, G45, G49, G51 and G58. Each item has a test, and the threat model is `docs/14`. G11 is kept as a written limit. Not run in the VM. |
| P7 Analyst console | R | Done | 2026-12-27 | 2026-12-27 | 7.1 to 7.7. Exit check passed: a lab attack (C1, live replay) appears as a chain in the console. Also resolved: G37, G42, G62, G67, I41. **Checked in the VM on 2026-12-28:** fresh clone and setup, all tests, live attacks, console, upgrade of an old installation (`attacks/results/live_p7.md`). |
| P8 Rigor and experiments | M | Done | 2026-12-27 | 2026-12-27 | 8.1 to 8.7 with result files. RQ2 holds. RQ1: version 1 is no better than grouping by address; version 2 is clearly better on new attacks by the same author. Found and fixed: I36 to I40, G57. Open: G18, G24, G66, G67 |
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

- [x] 2026-12-26: P5.1 to P5.6 done. Entity risk (`backend/app/risk/`), migration 0003, `GET /risk/entities`, quarantine on entity evidence with an allow-list, 34 new backend tests, evaluation `lab/risk_eval.py`. Frozen: half-life 336 h, ticket 70, escalate and quarantine 140.
- [x] 2026-12-26: P4.1 to P4.8 done. Correlation engine (`backend/app/correlation/`), Alembic migrations, `GET /incidents/{id}/chain`, 33 new backend tests, evaluation `lab/correlation_eval.py`. Frozen: 72 h window, 2 shared weak entities.
- [x] 2026-12-26: P3.10 done (G20). Command injection rule widened: more commands, full paths, function calls, shell arithmetic, server-side includes, Shellshock. Public payload recall: train 4 of 81 to 58 of 81, validation 5 of 32 to 20 of 32 (62.5%, 95% interval 45% to 77%). No ordinary text flagged in train or validation. Lab results unchanged. Files: `eval/results/p3_cmdi.json`, `evasion_p3_cmdi.json`.
- [x] 2026-12-26: P3.9 done. P1 and P2 evaluations re-run on train+val and the development campaigns; before and after in `lab/results/p3_before_after.md`. Payload and evasion results equal those after 3.3, as expected. C2, C4 and the test split were not run.
- [x] 2026-12-26: P3.8 done. `INSIDER_BULK_ACCESS` (T1530): 2,000 or more records in 24 h, or 30 or more different resources in 1 h for sources without record counts. C6 events detected 0% to about 87% at every speed, by the record count almost alone. 333 of 688 normal `analyst` reads are flagged, all while the insider misuses that account; 0 of 688 with the attack removed.
- [x] 2026-12-27: G45 done: the backend tests no longer touch the local database, 6 new tests and a check in CI. Before, 11 of 28 test files wrote to it (about 40 audit rows and 60 events per run). Checked on the local database: two full runs at once left every row count and the signature file identical. Five tests that relied on rows of other tests now create their own.
- [x] 2026-12-27: G49 done: automatic check of the audit log with a warning for managers, 9 new tests. Tried in the browser on a throwaway database: a changed row was in the server log after about 2 s (check every 3 s there), the warning appeared within a minute and stayed after the change was undone.
- [x] 2026-12-27: G41 done: wrong blocks at shared addresses 17 to 2 in 30 lab runs, detection unchanged, 8 new tests. Found and closed on the way: a login that crashes the bank was reported as an ordinary request with the typed name, which could have been used to look like many customers.
- [x] 2026-12-27: G58 done: the demo bank can refuse addresses that BankShield has blocked, off by default. 36 new tests. Checked over real loopback connections with harmless requests: a block reached the bank after 3.6 s, held while BankShield was down and ended on time.
- [x] 2026-12-27: G51 fixed: database connections no longer lose 2 seconds on Windows, 4 new tests.
- [x] 2026-12-27: **P6 done.** All steps and gaps closed, except G11, which is a written limit.
- [x] 2026-12-27: P6.8 done. Three security scans in CI. 24 findings of `bandit` (20 fixed, 4 explained), 2 of `pip-audit` (explained), 3 of `npm audit` (fixed). Found and fixed I34 and I35. 6.7 and the updated console were checked in the browser on a throwaway database.
- [x] 2026-12-27: P6.7 done. STRIDE threat model (`docs/14`), 45 threats in seven parts, each with its defence, test and what is open. Audit records for closed alerts, notes, refused requests and reading the log (G52, G60), and the right address in each (I33). 14 new tests; one checks that every test named in the document exists.
- [x] 2026-12-27: P6.6 done. Compliance list checked against the original texts and corrected; "Implemented" on every control was not true.
- [x] 2026-12-27: P6.5 done. 49 new tests for poisoned events and forged logs, each attack first tried on a throwaway PostgreSQL. Fixed I30 to I32, G46, G54, G55. Checked in the browser with hostile names and HTML.
- [x] 2026-12-27: P6.4 done. Second factor for all accounts, rotating refresh tokens, limits on guessing (G53). 35 more tests. Checked in the browser on a throwaway database: first and later login, reused code, logout, six tabs with expired tokens, 25 interrupted reloads. Found and fixed I28 and I29.
- [x] 2026-12-27: P6.3 done. Size, field and rate limits for ingestion, 45 new tests. Checked live on a throwaway database with a low limit: 120 events sent at once by the bank all arrived, each once. Found and fixed I27.
- [x] 2026-12-27: P6.1 done. Failure policy in `docs/12-failure-policy.md`, 19 new tests, checked live on a throwaway database (before: a crashing rule gave HTTP 500 and an SQL injection went unseen, and 10 events sent during a database outage were lost; after: the injection is reported and all 15 events arrive once). Lab replays (3 speeds, development campaigns and C7, seed 1) are identical before and after. Cost: about 2.5 ms per event.
- [x] 2026-12-27: X2 done. Tamper-evident audit log: hash chain, signed digests outside the database, check in the API, console and command line, migration `0004`, 65 tests, demo script. Lab replays (3 speeds, development campaigns and C7, seed 1) are byte-identical before and after.
- [x] 2026-12-26: P3.7 done. `STRUCTURING_SUSPECTED` (T1657: 3 or more transfers of 8,000 to 9,999 by one user or account in 24 h) and `MULE_FAN_IN_SUSPECTED` (T1657: 5 or more senders to one account in 24 h, each 1,000 or more, 10,000 or more in total). New development campaign C7 with harmless look-alikes: 70% of events at fast and normal speed, 0% low-and-slow. 80 of 240 school-fee payments flagged; no utility bill or large purchase flagged.
- [x] 2026-12-26: P3.6 done. Two rules: `PASSWORD_SPRAYING_SUSPECTED` (T1110.003, 5 or more users failing from one IP in 24 h) and `DISTRIBUTED_LOGIN_GUESSING` (T1110, 5 or more IPs failing for one user). Users who log in from the address are not counted. C3 events detected, 10 seeds: fast 20.6% to 59.6%, normal 0% to 59.6%, low-and-slow 0% to 20.4%; at least one alert in 10/10 runs at every speed. No benign event flagged (0 of 23,553), other campaigns unchanged. The successful login after the spray is still not detected.

- [x] 2026-12-26: P3.5 done, small version. `IMPOSSIBLE_TRAVEL` (T1078): a login more than 500 km from the user's previous one, faster than 900 km/h. Locations are made up. The distant login in C5 is detected in 10/10 runs fast, 3/10 normal, 0/10 low-and-slow; the slower profiles leave 8 hours or more, which is enough time to fly, so missing them is correct. The transfer that follows is still missed. The rule also catches some attacker logins in C1 and C3, only because the table places every attacker range abroad. 27 of 23,553 benign events flagged (0.1%), all of them the real user logging in after the attacker.

- [x] 2026-12-27: P7.1 to 7.7 done. Files and limits: "P7 in short" in section 0; the console is described in `docs/07`.
- [x] 2026-12-27: P8.1 to 8.6 done. Results and files: table in section 0.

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
| I6 | 2026-12-26 | P2 | Scanner-fuzzing rule (`NETWORK_RECON_FUZZING`) uses `datetime.now()`, so it cannot fire on simulated timestamps | That rule is not testable in the lab | Resolved 2026-12-27 | Fix in P3 or P6 (use `event.timestamp`); noted in `lab/README.md` |
| I7 | 2026-12-26 | P2 | Original scenario C (privilege abuse) produces no detection: `/api/v1/audit` is not in `ADMIN_RESOURCES` | README claim wrong | Resolved 2026-12-27 | A refused request (`unauthorized_access_attempt`) to `/api/v1/audit` now alerts; an allowed read never does. S3 goes from 0 to 100% at every speed. The rule was fitted to this one known scenario, so that is no evidence of general accuracy |
| I9 | 2026-12-26 | P0 | Simulation harness prints SUCCESS regardless; only scenario E asserts. Counts also accumulate across runs and pytest (seen again in the fresh clone: C printed 1, but that detection came from pytest). `requests` was missing from requirements | A to D cannot fail | Mostly resolved 2026-12-27 | Each scenario now checks the alerts of its own events, and the harness exits with an error if one is missed. A clean-DB reset is still missing (P6) |
| I10 | 2026-12-26 | P0 | P0 re-check found: `setup.ps1` required `psql` on PATH (not set by the installer) and never seeded the DB; CI never seeded the DB; `npm audit` reports 3 vulnerabilities (axios, follow-redirects, vite: 2 high, 1 critical) | Fresh clone and CI would fail; frontend deps vulnerable | Setup and CI fixed; npm Open | Update frontend deps in P6 and re-run `npm audit` |
| I11 | 2026-12-26 | P2 | `ips_service.evaluate_auto_quarantine` builds `IncidentNote(author_username=...)`, a field that does not exist (model needs `author_id`, a non-null FK). The IP is still quarantined, but the SOAR containment note is never written (9 failures in the live run) | Incident audit trail loses the auto-mitigation entry; warning in logs | Resolved 2026-12-26 (P5) | A note without an author now means that the system wrote it (`author_id` may be empty) |
| I12 | 2026-12-26 | P0 | Fresh-clone check: `setup.ps1` hangs forever after `initdb`, because `pg-local.ps1` used `Start-Process -Wait`, which also waits for the PostgreSQL server | Setup never finishes on a new Windows machine (hidden when the cluster is already running) | Resolved | Wait only for `pg_ctl` (`-PassThru` and `WaitForExit`). Second fresh clone: setup 84 s with cached pip packages, 25/25 and 26/26 tests, lint and build pass. `baseline-v0` still has the bug |
| I13 | 2026-12-26 | P2b | `scripts/setup_backend_venv.sh` checks for `passlib`, which is not in the requirements (found by reading, not run) | Ubuntu setup will probably fail at that check | Resolved 2026-12-26 | Replaced by `deploy/linux/setup.sh` (2b.6), which has no passlib check. The old script is left in place but the README no longer points to it |
| I14 | 2026-12-26 | P1 | First CI run of the eval tests failed (`2200101`): the frozen split hashes were taken from CRLF files, and Linux checks them out with LF | `verify_frozen` and `run_eval` would refuse to run on Linux; data unchanged | Resolved (CI green on `dce4e64`, [run](https://github.com/alokmevawala-git/bankShield/actions/runs/51865778197)) | `eval/hashing.py` normalises newlines before hashing. The recorded hashes were not changed |
| I15 | 2026-12-26 | P2b | An attack from the bank's own address (for example both on 127.0.0.1) makes BankShield quarantine that address, and it then refuses the bank's events with HTTP 403 | Detection goes blind part-way through a same-machine attack | Resolved 2026-12-26 | The IPS quarantine now exempts `POST /events` carrying the valid ingestion token, so a quarantined server keeps reporting. End-to-end test confirms a same-address attack stays fully visible. |
| I16 | 2026-12-26 | P2b | Auto mode blocked launching BankShield + demo bank together to run live attacks over real sockets (flagged as destructive) | The real-socket live run is unverified this session; in-process end-to-end test still passes | Resolved 2026-12-26 | Ran all 6 campaigns over real sockets in the isolated VM (2b.8). Detections match the event-level lab; see `attacks/results/live_vs_event.md` |
| I17 | 2026-12-26 | P2b | VirtualBox VM with EFI firmware hung at the VirtualBox logo after install (no bootloader found) | First Ubuntu install never booted; SSH never came up | Resolved 2026-12-26 | Recreated the VM with **legacy BIOS** firmware (fresh disk) and reinstalled; boots cleanly. Use BIOS for VBox+Ubuntu VMs |
| I18 | 2026-12-26 | P2b | VBox unattended install does not install `openssh-server` in the final system (only the installer has sshd) | Host could reach port 2222 but got connection aborts; no SSH into the VM | Resolved 2026-12-26 | Installed it from the VM console (`apt-get install -y openssh-server`). For the user's own VM, tick "Install OpenSSH server" in the installer |
| I19 | 2026-12-26 | P2b | On Ubuntu the private `.pgdata` cluster failed to start: `could not create lock file /var/run/postgresql/.s.PGSQL.5440.lock: Permission denied` (Debian defaults the socket dir to a root-owned path) | `deploy/linux/setup.sh` aborted at the cluster start | Resolved 2026-12-26 | `setup.sh` now appends `unix_socket_directories = '<PG_DATA>'` to postgresql.conf |
| I20 | 2026-12-26 | P2b | `attacks/live_rehearsal.sh` preflight grepped `'"vulnerable"'` but the health JSON is `"warning":"intentionally vulnerable"`, so the check failed | Rehearsal aborted before any attack (cosmetic; attack code checks vulnerability itself) | Resolved 2026-12-26 | Grep changed to `vulnerable` |
| I21 | 2026-12-26 | P3 | The older transfer rule runs `float()` on `amount` without a check, so a transfer event whose amount is not a number raises an error during detection (confirmed live 2026-12-27: HTTP 500, the event was stored but not analysed) | One malformed event from a trusted sender is not fully analysed | Resolved 2026-12-27 | Uses `app/detection/metadata.number()` like the newer rules; 14 tests with broken amounts |
| I22 | 2026-12-26 | P5 | Changing the half-life made the stored order of risky entities wrong | The list of highest risk was in the wrong order | Resolved 2026-12-26 | The order is recomputed at every start |
| I23 | 2026-12-27 | P5 | `lab.risk_eval` reused saved replays after a rule changed, so a re-run printed the old results | Old numbers could be reported as new | Resolved 2026-12-27 | Replays are stored per version of the code, so any edit forces a new one |
| I24 | 2026-12-27 | P6 | An IPv6 address blocked in one spelling could not be released in another (404). Found because one test uses a random address, so CI on `63b8883` failed by chance | An analyst could fail to release an address; CI failed about 1 run in 16 | Resolved 2026-12-27 | Blocks are stored in one spelling and released in any; the test now always uses the difficult case |
| I25 | 2026-12-27 | P6 | One crashing rule gave HTTP 500 after the event was stored, and no later rule ran (confirmed live) | An attacker who can crash a rule stays unseen | Resolved 2026-12-27 | Rules are isolated, the event is marked and an alert is raised (6.1) |
| I26 | 2026-12-27 | P6 | While the database was down, the demo bank counted events as failed and never sent them again (10 of 15 lost in the live check), and every request tried the database again | Blind period during an outage; all requests waited about 2 s each | Resolved 2026-12-27 | 503 means "not stored, send again"; the block list is retried every 5 s in a thread (6.1) |
| I27 | 2026-12-27 | P6 | One event with half a surrogate pair in its metadata made `GET /events` fail with HTTP 500, so the console could not list events. Too long fields, NUL characters and NaN gave HTTP 500 and the event was lost (all confirmed on PostgreSQL) | A sender could blind the analysts with one event | Resolved 2026-12-27 | Such events are refused with 422 (6.3). The demo bank already cleaned these values, so an attacker could not do it through the bank |
| I28 | 2026-12-27 | P6 | On Windows, `SECRET_KEY` in `backend/.env` was the example from the public repository, so anyone could sign a login as administrator | Complete bypass of the login for whoever reaches the server | Resolved 2026-12-27 | `scripts/mfa.py key` writes a random key, the setup scripts call it, and the server refuses the old one |
| I29 | 2026-12-27 | P6 | A page reloaded during a token refresh logged the user out and was recorded as a stolen token (first version of 6.4, found in the browser) | False alarms, annoyed analysts | Resolved 2026-12-27 | The old token works again for 30 seconds while its replacement is unused |
| I30 | 2026-12-27 | P6 | One event dated 2099 stopped automatic blocking of its address, and one dated 9999 made `GET /events` fail with HTTP 500 for everyone (PostgreSQL) | A sender with a wrong clock could blind the platform. Attackers cannot do it through the demo bank, which sets the time itself | Resolved 2026-12-27 | Impossible dates are replaced by the time of arrival |
| I31 | 2026-12-27 | P6 | Payload rules read only top-level text values. SQL injection in a parameter name or user name went unseen, also through the demo bank | Easy way around detection | Resolved 2026-12-27 | All text is read; lab results unchanged |
| I32 | 2026-12-27 | P6 | Without an account, a login name that was too long or held a NUL character gave HTTP 500 and no audit record (G54) | Unrecorded login attempts | Resolved 2026-12-27 | Refused with 401 and recorded |
| I33 | 2026-12-27 | P6 | Audit records of status changes always named 127.0.0.1, and those of manual blocks the blocked address, never where the person was | The record did not show where an action came from, although the compliance list said so | Resolved 2026-12-27 (6.7) | The address of the request is stored; older rows keep the old values |
| I34 | 2026-12-27 | P6 | `frontend/vite.config.js` opened the development server to the whole network when started with `npm run dev`. The installed `vite` had a critical flaw exactly for that case | Someone on the same network could have run code on the computer. The start scripts were not affected, they set 127.0.0.1 | Resolved 2026-12-27 (6.8) | Listens on 127.0.0.1, and `vite` is updated |
| I35 | 2026-12-27 | P6 | `test_parallel_alerts_open_one_incident` failed now and then: random test addresses came from a small range and repeated an address of an earlier run in the local database (G45) | A failing test without a fault in the platform | Resolved 2026-12-27 (6.8) | `new_address()` in `tests/conftest.py` draws from a far larger range. Cause removed with G45 |
| I36 | 2026-12-27 | P8 | `lab/correlation_eval.py` crashed inside the risk engine on every event since P6.1, and the server's own fault handling hid it | A re-run would have reported wrong numbers; no stored result is affected | Resolved 2026-12-27 | Stand-in accepts all arguments, and the lab stops when a part of the analysis crashes |
| I37 | 2026-12-27 | P8 | Lab runs with 9 workers hung for ever: Python 3.12 can stop replacing worker processes when `max_tasks_per_child` is set. It cost about 13 hours of waiting | No wrong result, only no result | Resolved 2026-12-27 | `in_batches` in `lab/multiseed.py` starts new processes for each batch and prints the progress |
| I38 | 2026-12-27 | P8.5 | Found by the load test: two events that blocked the same address at the same moment collided. The second event stayed "incomplete" until the later repeat | Under load an alert's follow-up came late; nothing was lost. The lab replays send one event at a time, so they never met it | Resolved 2026-12-27 | `quarantine_ip` inserts or waits, then updates. Test: `test_two_events_can_block_the_same_address_at_once`. All lab results re-run |
| I39 | 2026-12-27 | P8.5 | The new test for I38 failed on GitHub after the push. Its random IPv6 address sometimes has a leading zero (about 1 run in 6), which the app removes when it stores the address, so the two blocks had different addresses and never met | Only the test was wrong, not the app. CI was red for `c72043b`, and its later steps were skipped | Resolved 2026-12-27 | `new_address` in `backend/tests/conftest.py` gives the spelling that the app stores |
| I40 | 2026-12-27 | P8.7 | `CORRELATION_VERSION=2` in the environment was refused, because the text "2" was not accepted as a number | Version 2 could not have been switched on outside the lab. Found by running the PostgreSQL tests with it, before any release | Resolved 2026-12-27 | Plain number from 1 to 2 in `backend/app/core/config.py`. Test: `test_the_version_can_be_set_in_the_environment` |
| I41 | 2026-12-27 | P7 | The Incidents page jumped back to the first incident every 5 seconds, because its timer kept the first state of the page | An analyst could note or judge the wrong incident. Older than P7; found by trying the verdict buttons | Resolved 2026-12-27 | The choice is kept, the details of the previous incident are cleared at once, checked in the browser for 9 seconds |
| I42 | 2026-12-28 | P7 | The ignore rule `lib/` (meant for Python builds) also hid `frontend/src/lib` from git | The pushed console would not have built. Found in `git status` before the commit | Resolved 2026-12-28 | Exception in `.gitignore`; built from the committed files only |
| I43 | 2026-12-28 | P7 | `attacks/correlate.py` also counted incidents that were merged into others | The live report showed 20 incidents for password spraying instead of 1 | Resolved 2026-12-28 | Counts only visible incidents; live runs repeated |
| I44 | 2026-12-28 | G69 | The final run on AIT-ADS used up the memory (up to 10 GB for each of several processes, 16 GB in the computer); Windows crashed twice. Python's automatic clean-up was off for speed | Clean-up every 500 alerts: 110 MB, same result. **Before a long run, measure the memory of one job and multiply** |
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
| G4 | ~~Detectors are independent, with no correlation across events~~ Resolved 2026-12-26 (P4) | Checked | P4 | Done |
| G5 | ~~Regex rules bypassable by encoding~~ Confirmed and fixed for decodable tricks 2026-12-26 (3.1 to 3.3). Still open for tricks that need evaluation: string concatenation, `CHAR()`, shell variables and wildcards, more than 5 encoding layers | Checked | P3, P9 (limitation) | Medium |
| G6 | ~~Risk is per event, with unjustified weights~~ Resolved 2026-12-26 (P5): risk per entity, limits tuned, sensitivity measured. The 40/25/20/15 weights are still a choice, but had no effect on what is found | Checked | P5 | Done |
| G7 | ~~`/events` ingestion has no authentication dependency~~ Resolved 2026-12-26 (2b.4): service token, refused when none is configured. Rate and size limits remain (P6.3) | Checked | P2b | Done |
| G8 | ~~`X-Forwarded-For` first value is trusted unconditionally~~ Resolved 2026-12-27 (6.2): confirmed live that a made-up address in front got past a block. The header now counts only from `TRUSTED_PROXIES` and is read from the right; `X-Real-IP` is ignored; IPv4 written as IPv6 is the same address | Checked | P6 | Done |
| G9 | ~~Docstring says detection runs asynchronously, but it runs inline~~ Resolved 2026-12-27 (6.1): text corrected | Checked | P6 | Low |
| G10 | No banking API, so the lab can only generate events. **Addressed by P2b** (demo bank as live target) | Checked | P2 (state limitation), P2b | Medium |
| G11 | The block list, the login and event counters and the unfinished events live in the memory of one server process. With several processes, a new block would reach the others after up to 30 seconds. A restart loses no block, because the list is also in the database | Checked | P9 (limitation). **Decided 2026-12-27: keep it, only one process is used** | Low |
| G12 | ~~NIST mapping uses CSF 1.1 names (`PR.AC`)~~ Resolved 2026-12-27 (6.6) | Reported | P6 | Done |
| G13 | ~~Audit log described as "immutable"~~ Resolved 2026-12-27: the log is tamper-evident (X2), and the console, README and `docs/` say so. `plan/` keeps its old text with a note, because it is a historical document | Checked | X2 | Done |
| G14 | ~~No benchmarks (throughput, latency)~~ Resolved 2026-12-27: `lab/results/p8_load.md` | Checked | P8.5 | Medium |
| G15 | Limitations and threats to validity not documented | Checked | P9 | Medium |
| G16 | ~~No setup scripts for a fresh VM (one clone, one script, then run)~~ Resolved 2026-12-26 (2b.6/2b.7): `deploy/linux/setup.sh` and `deploy/windows/setup.ps1` do one-clone setup incl. the demo bank | Checked | P2b | Done |
| G17 | ~~Old `.sh` scripts hard-code `/home/alok/Project` and assume WSL~~ Resolved 2026-12-26 (2b.6): `deploy/linux/*.sh` are repo-relative, no WSL, private cluster. Old scripts left in place but unused | Checked | P2b | Done |
| G18 | ~~All ordinary samples are by the author, so every false-alarm figure rests on author text~~ Measured 2026-12-28 on 1,040,242 public requests: 43 false alarms per 10,000 (26 to 63), nearly all from the SQL rule (`WEB_FALSE_ALARMS.md`). Left as a limit: websites, not bank interfaces | Resolved | P9 (limitation) | High |
| G19 | Labels on the 536 public samples are source-asserted (about 4 of 48 inspected looked questionable). Hand-label a sample or report it as a threat to validity | Checked | P8 / P9 | Medium |
| G20 | ~~Command injection recall on public payloads is 0.08~~ Improved 2026-12-26 (3.10): 0.69 on train+val, 0.63 on validation alone. Still missed: aliases, wildcards, variables inside words, rare programs, and mail commands that the public set labels as command injection. Validation comes from the same public sources as train, so other sources may score lower. Public path (0.32) and SQLi (0.59) recall are still low, with the same cause (short pattern lists) | Checked | P9 (limitation) | Medium |
| G21 | The false-positive gain in the lab is partly in-sample (patterns were tightened on the same ordinary text). **Quote the public figure instead: 43 per 10,000 requests** (`WEB_FALSE_ALARMS.md`), next to validation (1 of 24) and the final test (1 of 25) | Resolved | P9 | High |
| G22 | While building P3 the author-written payload list in `eval/build_corpus.py` was read, and it contains samples that later went to the test split. The test split was not opened or evaluated, and patterns were tuned on train errors only | Checked | P9 (threat to validity) | Low |
| G23 | The spraying rule counts users per address, so five customers behind one shared address who fail and never log in within 24 h raise a false alert. In the lab every customer has their own IP, so its zero false positives do not cover this | Checked | P8 / P9 | Medium |
| G24 | A wide spray (fewer than 5 users per address) is found in 8, 8 and 1 of 10 runs (fast, normal, low-and-slow) when addresses change, and in 8, 7 and 0 of 10 when it stays under the limits. Accumulated risk adds nothing here. Measured in P8.2; it stays a weakness | Checked | P9 (limitation) | Medium |
| G25 | ~~Two rules on one failed login each open their own incident~~ Resolved 2026-12-26: alerts on one event share an incident | Checked | P4 | Done |
| G26 | Impossible travel uses made-up locations, with every attacker range far from every customer. It shows the logic works and says nothing about accuracy with real GeoIP, VPN users or travellers, and its extra C1 and C3 detections follow from that placement | Checked | P9 (limitation) | Medium |
| G27 | In campaign C5 the attack events carry a `geo` value and benign events do not, so a rule reading it would see the label. The rule ignores it (tested) | Checked | P9 (threat to validity) | Low |
| G28 | Mule fan-in cannot tell a mule from a school, landlord or shop that receives large payments from many customers (80 of 240 school-fee payments in C7 flagged). It needs account type or age, or a known-payee list, which events do not carry | Checked | P5 (allow-list), P9 (limitation) | High |
| G29 | Once an account crosses the insider limit, its normal reads are flagged too for up to 24 h (333 of 688 in the lab, one alert each) | Checked | Reduced in P4: C6 alerts now form one incident. The reads are still flagged | Medium |
| G30 | The insider limits are fixed numbers set against the lab's one analyst (1 to 19 records per read). Real staff differ, so they need per-user baselines. Sources without record counts, such as the demo bank, rely on the resource count, which finds only 24.7% of C6 at fast speed and 0% when slower | Checked | X5, P9 (limitation) | Medium |
| G31 | T1530 is named for cloud storage; the T1213 family (information repositories) may fit a bank database better. An export also gets the collection tag although C6 labels it exfiltration, which can affect chain order | Reported, check on attack.mitre.org | P9. No effect on chains in P4: collection and exfiltration may follow each other | Low |
| G32 | ~~Structuring and fan-in spread over days are missed~~ Resolved 2026-12-26 for C7: found in 10 of 10 runs by accumulated risk, about 9 days after the start | Checked | P5 | Done |
| G33 | Correlation is clearly better than IP-only grouping only under crowded load at normal speed (+5.5 points, re-run 2026-12-27), and clearly worse at normal load low-and-slow (-2.6) and on C7 (-6.4), where harmless school-fee alerts join the attack through a shared customer. RQ1 must be worded accordingly. This is version 1; version 2 (8.7) solves these cases in the lab | Checked | P9 | High |
| G34 | ~~Tactic order does harm when an attacker works in another order~~ (F1 4.8 to 9.7 points lower, P8.2). Version 2 only shows the order. Version 1 keeps the fault, because it is the evaluated one | Checked | P9 (limitation of version 1) | Done |
| G35 | One spray from many addresses gives about 6 incidents (C3, fast) with version 1. Version 2 joins them (H2: 1.1 incidents instead of 16), except at low-and-slow speed (3.7) | Checked | P9 | Low |
| G36 | Grouping and the audit log are written one at a time, so more senders bring little: 41 events per second with 1 sender, 58 with 4, 56 with 16 (P8.5). Enough for a demo, not for a large bank | Checked | P9 (limitation) | Medium |
| G37 | ~~The console does not show chains or merged incidents yet; only the API does~~ Resolved 2026-12-27 (7.1): graph and timeline in the console | Resolved | P7 | Medium |
| G38 | Accumulated risk is only a little better than a simple count of the same signals (+3.0 points). RQ2 must say that the weak signals bring most of the gain | Checked | P8, P9 | High |
| G39 | Chain context and the asset and actor factors changed nothing measurable, and fading brought no extra detection | Checked | P9 | Medium |
| G40 | The weak signals were designed by someone who knew the development campaigns, and halving their points loses almost the whole gain. New evidence from P8: C4 (held out) is found at low-and-slow speed only thanks to them, 10 of 10 runs; against attackers who stay under the limits they add 20 to 24 points. The same author wrote these attacks, and C4 resembles C7 | Checked | P9 (threat to validity) | High |
| G41 | ~~When attackers and customers share a few addresses, 0.5 to 0.7 addresses per run are blocked wrongly~~ Resolved 2026-12-27: people with an open session count too, not only those whose login was seen. Now 0.0 to 0.2 per run (2 in 30 runs instead of 17), detection unchanged. What is left happens in the first hours, before 5 customers were seen at an address | Checked | P6, P9 (limitation) | Done |
| G42 | ~~Entity risk is not shown in the console yet, only in the API~~ Resolved 2026-12-27 (7.7): "Highest risk now" on the Overview page | Resolved | P7 | Medium |
| G43 | Anyone can raise another user's score by failing logins with that name. It can open a ticket but never blocks | Checked | P9 (limitation) | Low |
| G44 | S3 and C6 both misuse the same `analyst` account, so the engine puts them into one incident and the evaluation counts that as mixing two attacks. This lowers the P4 precision since the S3 fix and comes from how the lab was built | Checked | P8, P9 | Medium |
| G45 | ~~Some backend tests write to the real local database and leave events, alerts, incidents, blocked addresses and audit rows behind~~ Resolved 2026-12-27: each run uses a schema of its own and connections to the real tables are refused. Older test rows are still there; the user decides about `reset.ps1` | Checked | P6 | Done |
| G46 | ~~Uvicorn rewrites the client address from `X-Forwarded-For` for connections from 127.0.0.1. The demo bank says it does not trust that header, but on one machine an attacker could still choose the address it reports (found by reading, not run)~~ Resolved 2026-12-27 (6.5): the bank ignores the header | Reported | P6 (`proxy_headers=False` in `demobank/__main__.py`) | Done |
| G47 | The settings of P4 and P5 were tuned before the S3 fix and were not tuned again | Checked | P9 (say so) | Low |
| G48 | The digest file and the signing key are on the same machine as the database. Someone who controls that machine can forge the log, and someone who can change both database and file can cut off the newest rows. Copying `audit-digests/` elsewhere is a manual step | Checked | P9 (limitation) | Medium |
| G49 | ~~Nobody is alerted when the audit log is broken~~ Resolved 2026-12-27: the server checks the log every 10 minutes and warns managers in the console and in the server log. Limits: no email, up to 10 minutes late, a full read each time (rarer as the log grows) | Checked | P6 | Done |
| G50 | ~~Audit rows are written one at a time. To be included in the load test~~ Done 2026-12-27: included in all figures of P8.5, and the log was intact after 12,000 events. See G36 | Checked | P8.5 | Low |
| G51 | ~~On Windows each new database connection to `localhost` takes 2 s~~ Resolved 2026-12-27: the server connects to `127.0.0.1` when the setting says `localhost` (median 2,067 ms before, 53 ms after). No `.env` needs a change, and both spellings use the same signature file of the audit log. The lab reset and the console's proxy use `127.0.0.1` too. Tests: `backend/tests/test_database_address.py` | Checked | P6 | Done |
| G52 | ~~Closing an alert and adding a note to an incident leave no audit record (found by reading while doing 6.1)~~ Resolved 2026-12-27 (6.7) | Checked | P6.7 | Done |
| G53 | ~~Login has no rate limit, so passwords of analysts can be guessed as fast as the server answers~~ Resolved 2026-12-27 (6.4): 5 wrong passwords per user and address, 30 per address, 5 wrong codes per user in 5 minutes | Checked | P6.4 | Done |
| G54 | ~~A login with a user name longer than 50 characters probably fails with HTTP 500 and leaves no audit record, because the column holds 50 (found by reading, not run)~~ Resolved 2026-12-27 (6.5): I32 | Reported | P6.5 | Done |
| G55 | ~~Events may carry any time, also far in the future or past, which can disturb time windows and fading risk. The rules skip values nested inside lists or objects (found by reading)~~ Resolved 2026-12-27 (6.5): I30, I31 | Reported | P6.5 | Done |
| G56 | An address with logins of 5 or more people is never blocked automatically, so an attacker with 5 accounts avoids the block. Since G41 five people with an open session are enough. With logins in the last 24 hours there is not even a note, only the incident | Checked | P9 (limitation) | Medium |
| G57 | The rule for directory probing (`NETWORK_RECON_FUZZING`) counts from the server's clock, not from the time of the event, so it misses events that arrive late and never fires in the lab (found by reading) | Fixed 2026-12-27 | P8 | Low |
| G58 | ~~The automatic block protects only BankShield, so a blocked attacker can go on attacking the bank~~ Resolved 2026-12-27: with `DEMOBANK_BLOCKLIST=true` the bank fetches the list every 5 s and refuses these addresses. Off by default. Limits: the first attacks get through, a delay of up to 5 s, a new address avoids it, G56, and wrong blocks (G41) lock customers out of the bank too. Not measured live | Checked | P6 | Done |
| G59 | PCI DSS 8.2.8 and 8.3.4 are not met: sessions may idle 60 minutes (allowed: 15) and an open page keeps them alive; wrong passwords block for 5 minutes (required: 30) | Checked | P9 (limitation). **Decided 2026-12-27: keep the current limits** | Medium |
| G60 | ~~Reading the audit log and refused console requests leave no audit record (PCI DSS 10.2.1.3, 10.2.1.4)~~ Resolved 2026-12-27 (6.7). Still without a record, on purpose: requests without a valid login | Checked | P6.7 | Done |
| G61 | PCI DSS was read in a copy hosted by a university, and RBI's itemised list of repealed circulars could not be opened | Checked | P9: compare with the originals before citing | Medium |
| G62 | ~~A NUL character in a note or a filter gives HTTP 500 (PostgreSQL). Only logged-in users can do it, and only their own request fails~~ Resolved 2026-12-27: answered with 422, tested on PostgreSQL | Resolved | P7 | Low |
| G63 | The console sends no `Content-Security-Policy` or frame headers, and nothing uses TLS. `BIND_HOST=0.0.0.0` is refused only by the demo bank, not by BankShield (found by reading) | Reported | P9 (limitation) or P7 | Medium |
| G64 | An analyst can block the address of a colleague, unless it is on the allow-list. It is recorded | Reported | P9 (limitation) | Low |
| G65 | `python-jose` has a known flaw without a fix (PYSEC-2026-4298) and brings in `ecdsa`, which has another (PYSEC-2026-1325). Neither can be reached here, because only HS256 is accepted. A maintained library such as PyJWT would remove both | Checked | P7 or P9 (limitation) | Low |
| G66 | The limit for event senders (100 per second for each sender) is higher than what one BankShield process can analyse (about 40 to 60 per second), so the limit does not protect against overload | Checked | P9 (limitation), or lower the default | Low |
| G67 | ~~Version 2 looks up the first login address of a user for each alert. This takes about 13 ms with 200,000 stored events and grows with their number. An index on the lower-case user name and time would solve it~~ Resolved 2026-12-27: index in migration 0007. Worst case (a user without history, 200,000 events) 103 ms before, 0.7 ms after | Resolved | P7 or P9 (limitation) | Low |
| G68 | Version 2 still joins two crimes on one customer if both come from unusual addresses (H4 and H5), and takes the first person seen on an account for its owner | Checked | P9 (limitation) | Medium |
| G69 | ~~The grouping has no entity "machine"~~ Resolved for the grouping 2026-12-28: option `CORRELATION_MACHINES`, tested on six unseen scenarios (`AIT_ADS_FIT.md`). The risk score knows them since G73 | Resolved | Done | Medium |
| G70 | ~~Version 1 slow when an address used by many raises many alerts~~ Resolved 2026-12-28: the comparison reads each incident once. 522 seconds before, 174 now for 9,640 alerts; version 1 is no longer slower than version 2. Stored lab results identical (297 of 297) | Resolved | With G69 | Medium |
| G71 | The SQL pattern "text ends in `--`" causes 3,638 of 4,452 false alarms on public web traffic, mostly the privacy code `1---` of advertising services. Counting it only after a space, quote or bracket would remove most, but may miss `id=1--`. Not changed; a new figure would need other data | Checked | User decides | Medium |
| G72 | The payload rules are not usable on request bodies: 684 false alarms per 10,000 form and JSON bodies. The demo bank does not send bodies, so keep it so | Checked | P9 (limitation) | Medium |
| G73 | ~~The risk score was never compared with a published method on foreign attacks~~ Done 2026-12-28 (`AIT_ADS_RISK.md`): 98.9% against 89.0% AUROC, not significant (p 0.094). Stays open as a limit: six runs of one attack plan may be too few for a gain that varies this much | Resolved | Done | Medium |

### Open questions
| ID | Question | Needed by | Decision |
|---|---|---|---|
| Q1 | Submission deadline? It decides whether P6, P7 and extras fit. | Now | |
| Q2 | Will a thin demo bank API be added later to make the lab a true red team? | After P4 | **Decided 2026-12-26: yes, add a bank system (P2b).** |
| Q3 | Which GeoIP source for impossible travel (offline GeoLite2 license terms)? | P3 start | **Decided 2026-12-26: none.** Small version with a made-up location table. |
| Q4 | Which RBI direction applies, and what do its SOC rules say? | P6 | **Answered 2026-12-27:** RBI/DoS/2026-27/410 (31 July 2026) for commercial banks. Paragraph 215 asks for log collection and correlation with a SIEM (`docs/13`). |
| Q5 | Is the design document for temporal correlation available to base P4 on? | P4 start | **Decided 2026-12-26: there is none.** Own design in `CORRELATION_DESIGN.md`, built to industry practice. |
| Q6 | Which hypervisor for the attack VM? Windows 11 Home has no Hyper-V, so VMware Workstation or VirtualBox. | P2b start | **Decided 2026-12-26: VirtualBox** (7.2.6 already installed). |
| Q7 | Guest OS in the VM? | P2b start | **Decided 2026-12-26: a new Ubuntu Server 24.04 LTS 64-bit VM.** No desktop, so the console is opened from the host browser through an SSH tunnel. |
| Q8 | GitHub remote URL and public or private repo? Push only after the user approves. | P2b end | **Decided 2026-12-26: `origin` = `alokmevawala-git/bankShield`, stays public.** |
| Q9 | Build the tamper-evident audit log (X2) now, in P6, or not at all? | P6 | **Decided 2026-12-27: now**, before the rest of P6. |

---

## 6. Metrics tracker (fill in as phases complete)

| Metric | Baseline | Latest | Target |
|---|---|---|---|
| pytest passed / total | ? / 25 | 638 / 638 (2026-12-27); repo-root tests 186 / 186 | all |
| Simulation scenarios passing | ? / 5 | 5 / 5 (2026-12-27, clean DB, checked by the harness) | 5 / 5 |
| SQLi recall / FPR (train+val, all; test not yet run) | 0.750 / 0.155 (author only, 270 samples) | P3.3: 0.616 (author 0.775, public 0.589) / 0.010. Before: 0.594 / 0.155 | |
| Command injection recall / FPR (train+val, all) | 1.000 plain, author only / 0.031 | P3.10: 0.764 (author 1.000, public 0.690) / 0.000. P3.3: 0.277 (author 0.914, public 0.080) / 0.000. Before: 0.257 / 0.031 | |
| Path traversal recall / FPR (train+val, all) | 1.000 plain, author only / 0.000 | P3.3: 0.505 (author 1.000, public 0.319) / 0.000. Before: 0.444 / 0.000 | |
| Evasion recall, any rule (train+val) | 0.259 (27 samples) | P3.10: 0.714. P3.3: 0.607 (56 samples). Before: 0.411 | |
| Lab: campaign events detected, fast / normal / low-and-slow (seed 1) | C1 75/35/35%, C2 100/100/100%, C3 12/0/0%, C4 0/0/0%, C5 0/0/0%, C6 0/0/0% | 10 seeds, mean (95% CI): C1 75/35/35%, C3 20.6 (16.6 to 24.6)/0/0%, C5 and C6 0/0/0%; held out: C2 100/100/100%, C4 0/0/0%. No CI means every seed gave the same value. After P3.6: C3 59.6 (58.7 to 60.6)/59.6 (58.7 to 60.6)/20.4 (16.6 to 24.1)%. After P3.5: C5 25.0/7.5 (0.0 to 16.1)/0%. After P3.8: C6 86.6/86.9/86.6%, C7 (own stream) 70/70/0% | |
| **Grouping on six recorded attacks by others (AIT-ADS), BCubed F1** | Version 1: 29.5%, version 2: 27.1% | With machines 68.7%; same machine 49.7%; time only 2.2%, with routine alerts apart 59.8%. Main test +19.0 points (14.9 to 23.1), p 0.031 | |
| **Order of alerts on six recorded attacks by others (AIT-ADS), AUROC** | Ours without machines: 53.1%, rule level: 63.6% | With machines 98.9%; published method, past only 89.0%; routine alerts last 97.6%. Main test +10.0 points (-0.3 to +20.2), p 0.094, **not significant** | |
| **False alarms on public ordinary web traffic** (one run, frozen rules) | | 42.8 per 10,000 requests (26.3 to 62.8 by website); SQL 40.8, command 0.7, path 1.4, scanner 0; visited sites only 30.2 | |
| **Final test split (P8.6), recall / false alarms** | | All rules 0.684 (0.602 to 0.756), public texts 0.618; SQLi 0.571, command injection 0.703, path traversal 0.917; 1 of 25 ordinary texts flagged | |
| **Held-out campaigns C2 and C4 (P8.6), found with alerts / with risk** | | Fast and normal 100% / 100%, low-and-slow 50% / 100%; 0 false tickets | |
| Attackers who stay under the limits (P8.2), found with alerts / with risk | | Fast 62 / 86%, normal 42 / 62%, low-and-slow 20 / 40% | |
| Alerts per incident (no correlation) | 1.0 (89 detections gave 89 incidents, fast run; identical live on PostgreSQL and offline on SQLite) | | |
| Alerts per incident (with correlation) | 1.0 | Normal load, seeds 11 to 20, fast / normal / low-and-slow: 10.3 / 8.9 / 6.9 (2026-12-27) | |
| Chain precision / recall (BCubed) | 1.000 / 0.180, 0.160, 0.141 (one incident per alert) | Normal load, fast / normal / low-and-slow: 0.781/0.685, 0.828/0.687, 0.903/0.883 (2026-12-27). Attack alerts only, precision is 0.965 to 0.985 | |
| Grouping of new attacks H1 to H6 (P8.7), BCubed F1, version 1 / version 2 | | Fast 64.1 / 93.1%, normal 59.6 / 96.8%, low-and-slow 77.6 / 93.0% (one run, same author) | |
| Low-and-slow attacks found, alerts alone | | 58.3% (2026-12-27; mean of 4 streams, seeds 11 to 20); normal load 77.8%, C7 0% | |
| Low-and-slow attacks found, with accumulated risk | | 96.9%; normal load 96.7% (92.8 to 100), C7 100% (1 campaign). Simple count: 93.3%. False tickets 0.47 per run over all speeds, wrongful quarantines 0.14 | |
| Benign events flagged (fast / normal / slow, seed 1) | 25/990, 19/990, 19/990 (28% of hard negatives flagged) | 10 seeds, development stream: 2.5% (2.1 to 2.9), 2.2% (1.7 to 2.7), 2.2% (1.9 to 2.5); hard negatives 23% to 24%. After P3.6: 0% at every speed, partly in-sample (G21). After P3.8: 2.5/1.8/0.4% (G29); C7 stream 1.3/1.3/0% (G28) | |
| Audit row write, median, one row per commit | 1.8 ms (before X2) | 4.7 ms: 3.0 ms chained, 1.6 ms more for the signature. 8 writers: 313 rows/s, before 884 (2026-12-27) | |
| Ingestion throughput (events/s) | | 41 with 1 sender, 58 with 4, 56 with 16 (lab mix, block check on); ordinary traffic only: 61, 84, 76 (P8.5, one computer) | |
| Detection latency p95 (ms) | | 78 with 1 sender, 210 with 4, 912 with 16 (lab mix); ordinary traffic only: 29, 80, 286 | |

---

## 7. Decision log

| Date | Decision | Reason |
|---|---|---|
| 2026-12-28 | The result of G73 is reported as not significant, with the simple methods beside it. `CORRELATION_MACHINES` stays off by default. | The plan allowed one test and it gave p 0.094. Nothing is tuned or run again. |
| 2026-12-28 | The last four of 70 results of the final AIT-ADS run (ours, all recordings at once) are left out. | User: only if necessary. The main test is complete without them. |
| 2026-12-28 | Machines are an option (`CORRELATION_MACHINES`), off by default, with a 1 hour window and "routine from 5 a day". Chosen on two scenarios of AIT-ADS, then frozen. | Versions 1 and 2 must keep their results. The bank does not need it. |
| 2026-12-28 | No rule is changed because of the false alarms on public traffic; a possible change is listed (G71). | The result has been seen, so the same data can no longer test a change. |
| 2026-12-28 | Next: false alarms on public web traffic (G18), then machines in the grouping and AIT-ADS (G69). | The user left the choice to us. Both bring in data by other people; the first is small and independent. |
| 2026-12-28 | AIT-ADS is scored with the authors' label for each alert, not with the times of the phases. Repeats within 60 seconds count once, joined without looking at labels. | The times mark ordinary alerts as attack and miss 72,191 attack alerts in two scenarios. Without joining, two scans decide the whole result. |
| 2026-12-27 | A verdict takes a new incident to "triaged". | Correlation merges only incidents that nobody has taken on; a judged incident must not disappear into another one. |
| 2026-12-27 | Two versions of the correlation rules, side by side (8.7). Version 1 stays the default and keeps its results. | The user's wish. Changing version 1 would have made the final results of P8.6 describe another system. |
| 2026-12-27 | Version 2 asks for 2 shared victims, although 1 scored 0.6 points higher on the development attacks. | One customer who mistypes at two addresses is no evidence of an attack; the lab has few such cases. |
| 2026-12-27 | P7 gets live charts in the console (7.7). The charts of P8 stay fixed pictures of the lab results. | The user's wish. |
| 2026-12-27 | Keep the login limits as they are (60 idle minutes, 5 minutes of lockout), although PCI DSS 8.2.8 and 8.3.4 ask for more. | The user's choice: easier for demos. Named as a limitation in `docs/13`. |
| 2026-12-27 | The second factor is required for every account, with no switch to turn it off (6.4). | The user's choice. The first login sets it up. |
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
| 2026-12-26 | Fixed I11 in P5 after all: a note without an author is a system note. | P5 rewrote this code, and no invented system user is needed. |
| 2026-12-26 | Impossible travel is built as a small version without a GeoIP database. | User choice. The lab uses documentation addresses, which have no real location, so a real database could not place them. |
| 2026-12-26 | Impossible-travel confidence is 0.75, which keeps its highest possible risk score (83.75) under the auto-quarantine limit of 85. | The rule also fires on the real user's address when they log in after an attacker, and that address must not be blocked. |
| 2026-12-26 | Spraying rule uses a 24 h window and 5 users per address. | Compared on C3 in `lab/results/spraying_thresholds.md`. 3 users or 72 h detects more, but would alert on a few customers behind one shared address who forget their passwords. |
| 2026-12-26 | New development campaigns run as their own stream (`SEPARATE` in `lab/holdout.py`); C7 is the first. | Adding a campaign to the development stream changes its random draws, so results would no longer compare with the baseline. |
| 2026-12-26 | Structuring counts transfers from 8,000 (80% of the limit), 3 in 24 h; fan-in needs 5 senders of 1,000 or more. | `lab/results/p3_thresholds.md`. From 9,000 misses more than half. Three senders detect more but flag more school fees. |
| 2026-12-26 | Insider rule: 2,000 records in 24 h or 30 resources in 1 h. | 30 is the lowest compared resource limit with no false alert on normal work without an attack; 20 flagged 29 of 688 and 25 flagged 10. |
| 2026-12-26 | Added step 3.10 for command injection. Commands that are also English words need a shell-looking argument, and `id` or `ps` only count at the end of a command. | User choice (G20). Keeps ordinary text such as "passport & id card" or "sort by date" unflagged. Tuned on train only; validation was scored once, after tuning. |
| 2026-12-26 | The rules of 3.7 and 3.8 use confidence 0.75, like impossible travel. | Keeps the risk score under the auto-quarantine limit, so customers and analysts are not locked out by one alert. |
| 2026-12-26 | P3.3 is measured on train+val, not on the test split as the P3 text in PLAN.md says. | The test split stays frozen until the final run (P8.6). |
| 2026-12-26 | Rules match the raw text first, then the normalized views. | Normalization can then only add detections, never hide one. |
| 2026-12-26 | Path traversal is tagged collection / T1005, not T1083 as in campaign C2. | In ATT&CK, T1083 belongs to discovery. C2 is frozen, so its label stays; its tactic (collection) is the same. |
| 2026-12-26 | The attack VM uses legacy **BIOS** firmware (not EFI), and the installer must install OpenSSH server. | VirtualBox + Ubuntu with EFI hung at the firmware logo (I17); the VBox unattended installer omits sshd (I18). BIOS boots reliably. |
| 2026-12-26 | 2b.8 live attacker source IPs are loopback `127.0.0.2-4` (never `.1`). | `.1` is how the demo bank delivers events to BankShield; keeping it out of the attack pool means an IPS block can never cut the event feed. Single-host lab, so geo/impossible-travel (C5) can't map these to locations — a documented live limitation. |
| 2026-12-26 | Correlation uses strong and weak evidence, never reopens closed incidents and never merges two incidents in progress. | Same as Microsoft Defender and Google SecOps where documented; protects work already done. |
| 2026-12-26 | Correlation settings frozen: 72 h window, 2 shared weak entities. | Highest mean F1 on seeds 1 to 5 (`lab/results/correlation_tuning.md`), but 48 h is practically equal. |
| 2026-12-26 | Database changes go through Alembic migrations; `seed.py` applies them and the backend refuses an outdated database. | Existing databases keep their incidents, and a missing column fails at start with a clear message. |
| 2026-12-26 | Risk adds up from alerts and from weak signals that never alert on their own. | Every lab alert already opens a ticket, and the missed slow attacks raise none, so adding up alerts alone finds nothing new. |
| 2026-12-26 | Quarantine needs a score of 140 and alerts from two different events, never weak signals alone. One critical event no longer blocks. | The plan asks for entity-level evidence. Cost: the attacker gets at least one more request. The test and simulation E were changed to send two events. |
| 2026-12-26 | Risk settings frozen: half-life 336 h, ticket 70, escalate and quarantine 140. | Rule fixed before the first run: most attacks found with at most 1 false ticket per run (`lab/results/risk_tuning.md`). |
| 2026-12-27 | The audit log is chained by the application, not by a database trigger, and each commit is signed at once instead of every few minutes. | A trigger would also give a valid hash to a row that someone adds in the database. Signing at once leaves no period in which only the chain protects the rows. Cost: 1.6 ms per commit. |
| 2026-12-27 | Digests are signed with Ed25519, not HMAC. The key cannot be rotated. | An auditor can check with the public key and cannot forge anything. Rotation would need a list of old keys. |
| 2026-12-27 | P6 comes before P8. | User choice. Changes to the platform after the final experiments could mean running them again. |
| 2026-12-27 | Invalid events are refused, not repaired by the server. | Silently changing a value would falsify evidence. The sender knows the original and must shorten it itself. |
| 2026-12-27 | The demo bank refuses requests that it cannot report in full. | An attack could hide in the part that is left out. |
| 2026-12-27 | Failure policy: access and changes fail closed, unknown clients pass the block check, events are never lost silently. | Refusing everyone would let an attacker turn a database failure into an outage. Full table: `docs/12-failure-policy.md`. |
| 2026-12-27 | A crashed rule raises an `ANALYSIS_INCOMPLETE` alert, but opens no incident, adds no risk and is not shown in `/health`. | It is a fault, not evidence of an attack. `/health` is public and would tell the attacker that the crash worked. |
| 2026-12-27 | The server does not start without its database. | It would not know who is blocked. |
| 2026-12-27 | Every refused request of a logged-in user is recorded, those of strangers are not. | The user is known and answers for filling the log. A stranger could fill it unseen. |
| 2026-12-27 | The demo bank gets a check against the block list (G58), off by default. | User choice. Blocking did not stop an attack on the bank. Off by default keeps earlier live results comparable and allows a with/without measurement. |
| 2026-12-27 | Backend tests run in a PostgreSQL schema per run, not in a second database or in memory (G45). | The database user may not create databases, and parallel events, locks and migrations need real PostgreSQL. The test that checked the user's own audit log now checks the log of the test run: `audit_log.py verify` and the automatic check cover the real one, and the test itself added rows to it. |
| 2026-12-27 | P6 is closed with G11 as a written limit. | User choice. The project runs one server process, and a shared list would change no result. |

---

## 8. Session log

| Date | Phase and steps | What was done | Time spent |
|---|---|---|---|
| 2026-12-28 | Risk score against a published method (G73) | Method of Uetz et al. written anew and checked against the paper, machines as an option of the risk score, plan frozen, one final run on six recordings: +10.0 points, not significant (p 0.094). Notes. Pushed with the user's approval. | |
| 2026-12-28 | False alarms (G18), machines (G69, G70) | Method frozen, then one run on 1,040,242 public requests. Machine as an option, developed on two scenarios, plan frozen, final run on six unseen ones: better in all six. Slow comparison fixed. The computer crashed twice (I44). 24 new tests. Not pushed. | |
| 2026-12-28 | AIT-ADS fit check, deep search | Read the paper and scripts, found labels for each alert, small try on one scenario, `AIT_ADS_FIT.md`. Search for datasets, papers, rules and projects, `IMPROVEMENT_IDEAS.md`. No rule changed. Found G69 and G70. | |
| 2026-12-28 | Push, search, dataset | P7 pushed, GitHub green. Searched for similar projects and papers. Downloaded AIT-ADS for a fit check, handed over to a new session. | |
| 2026-12-28 | P7 check in the VM | At the user's wish, before the push: fresh clone from a bundle, setup, all tests, C1, C3, C5 and C6 live with both rule versions and with the block list, console through an SSH tunnel, upgrade of the old installation with its data. Found I43. | |
| 2026-12-27 | P7.1 to 7.7 | Pushed 8.7 (CI green). Attack graph, timeline, verdicts, live charts, tactic tags and lab results in the console; checked in the browser at desktop and phone size with 567 lab events on a throwaway server. Found by trying it: the selection jumped back (I41), and lab events were too old for the live charts (`--until-now`). | |
| 2026-12-27 | P8.7 and push of P8 | Pushed P8; one new test failed at random on GitHub (I39), corrected and pushed. Wrote and froze six new attacks, found the causes of the weak cases of version 1, built version 2 beside it, compared each addition, froze it, ran both once on the new attacks. 36 new tests. | |
| 2026-12-27 | P8 8.1 to 8.6, finished | Found why the lab run hung (I37). Adaptive attackers, frozen re-run, significance, sweep, load test. The load test found a collision when two events block one address (I38); fixed, and all lab results re-run: identical. Final run on C2, C4 and the test split, once. 26 new tests in this session. P7 gets live charts (7.7). | |
| 2026-12-27 | P8 8.3 to 8.5 | Wrote the significance, sweep and load-test scripts while the adaptive run was going. Session changed at 76% usage, as the user asked. No P8 result is final yet. | |
| 2026-12-27 | P8, first part | Fixed G57 and I36, widened path traversal, built the adaptive attackers, froze the rules. Went on in a new session because of the usage limit. | |
| 2026-12-27 | P6 closed | Ran all tests again (725 pass), pushed G51, G58, G41, G49 and G45 (CI green), wrote down G11 as a limit, prepared P8. | |
| 2026-12-27 | P6, G45 | Moved the backend tests into schemas of their own, with a guard and a check in CI. Committed, not pushed. | |
| 2026-12-27 | Handoff | Brief rewritten for a new session after G58, G41 and G49. | |
| 2026-12-27 | P6, G49 | Committed G41. Built the alarm for a changed audit log, tried it in the browser, documents and compliance entry updated. Committed, not pushed. | |
| 2026-12-27 | P6, G41 | Found the cause on the tuning seeds, compared four options, built the fix, re-ran both risk evaluations. Committed, not pushed. | |
| 2026-12-27 | P6, G58 | Block list for the demo bank: endpoint, background thread, switch, 36 tests, documents, compliance entry stored again. All tests pass, audit log intact, lab results identical. Committed, not pushed. | |
| 2026-12-27 | Handoff | Checked the G51 fix again (666 tests pass, connection 0.06 s), wrote the design for G58. | |
| 2026-12-27 | P6, G51 | Pushed `0bbff55`; 6.6 to 6.8 were pushed by the parallel session (CI green). Measured and fixed the slow `localhost` connections. All tests pass. Committed later the same day. | |
| 2026-12-27 | P6 6.8 | Security scans in CI, console libraries updated, development server closed to the network, one unreliable test fixed. Committed 6.6, 6.7 and 6.8 separately and pushed. | |
| 2026-12-27 | P6 6.7 | Threat model, missing audit records, compliance entries updated and stored again. | |
| 2026-12-27 | P6 6.6 | Committed 6.3 to 6.5. Read NIST CSF 2.0, PCI DSS v4.0.1 and the RBI directions of 2026, rebuilt the compliance list and page. | |
| 2026-12-27 | P6 6.5 | Tried poisoned events, dates, login names and log lines on a throwaway database, fixed what worked, wrote the tests. | |
| 2026-12-27 | P6 6.4 | Second factor and refresh tokens, backend, console, command line, simulations and tests. Replaced the public example login key (I28). | |
| 2026-12-27 | P6 6.3 | Pushed 6.1 (CI green). Tried bad events on PostgreSQL first, then added size, field and rate limits, made the bank wait on 429 and refuse oversized requests. 45 new tests. | |
| 2026-12-27 | P6 6.1 | Confirmed the three suspected faults live, then wrote and tested the failure policy: isolated rules, 503 without a database, block list kept, unfinished events analysed later, bank resends. 19 new tests, migration `0005`. | |
| 2026-12-27 | X2 | Built the tamper-evident audit log with 65 tests, checked it in the console on a throwaway database, upgraded the local database, measured the cost, updated README and docs. Pushed. The user chose P6 next. | |
| 2026-12-27 | Full check, fixes, 6.2 | Pushed P5 (`945a14b`). Ran everything live on a throwaway database, then fixed I7, I21, G8, I9 and I23 with 35 new backend tests, corrected console labels and docs, re-ran the P2, P4 and P5 evaluations. Pushed. Next: X2. | |
| 2026-12-26 | P5 5.1 to 5.6 | Pushed P4 (`1d0e138`, CI green). Entity risk with weak signals, quarantine on entity evidence, 34 backend tests, tuning, comparison with a simple count, ablation. Committed and pushed on 2026-12-27. | |
| 2026-12-26 | P4 4.1 to 4.8 | Correlation engine, migrations, chain API, 33 backend tests, tuning and final comparison. Pushed. | |
| 2026-12-26 | P3 3.10 | Pushed 3.7 to 3.9 (`cefbc5a`, CI green). Widened the command injection rule, 61 more backend tests, P1, evasion and lab re-run. Pushed. | |
| 2026-12-26 | P3 3.7 to 3.9 | Pushed 3.5 and 3.6 (`17c172f`, CI green). Structuring, mule fan-in and insider rules with 28 backend tests, campaign C7, threshold comparison, full P1 and P2 re-run. P3 finished and pushed. | |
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
