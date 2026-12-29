# BankShield Implementation Roadmap (v2)

Work through phases **in order**. Details and exit criteria are in [PLAN.md](PLAN.md). Status is tracked in [PROGRESS.md](PROGRESS.md).
Priority: **M** = mandatory, **R** = recommended, **O** = optional. Effort is in rough focused working days.

| Order | Phase | Priority | Effort | Depends on | Key deliverable |
|---|---|---|---|---|---|
| 1 | P0 Baseline and hygiene | M | 1 to 2 | none | Green tests, CI, pinned deps |
| 2 | P1 Evaluation foundation | M | 3 to 4 | P0 | Labeled payload corpus, metrics runner, baseline results |
| 3 | P2 Event-level red-team lab | M | 5 to 6 | P0 | Labeled campaigns C1 to C6 at 3 speeds, replayer |
| 4 | P2b Demo bank and live red team (VM) | M for live tests | 8 to 10 | P2 | Vulnerable demo bank, live attacks, one-clone VM setup scripts |
| 5 | P3 Detections and hardening | M | 6 to 7 | P1, P2 | Normalizer, 3 new detectors, evasion results |
| 6 | P4 Correlation engine | M | 8 to 10 | P2, P3 | Chains, merged incidents, RQ1 table |
| 7 | P5 Risk-based alerting | M | 4 to 5 | P4 | Accumulated risk, ablation, RQ2 table |
| 8 | P6 Engineering hardening | R | 4 to 5 | P0 (some parts P2) | Fail policy, XFF fix, MFA, threat model (ingestion auth pulled into P2b) |
| 9 | P7 Analyst console | R | 4 to 5 | P4 | Chain graph, timeline, feedback loop |
| 10 | P8 Rigor and experiments | M | 4 to 5 | P5 | Seeds and CIs, adaptive attacker, load test |
| 11 | P9 Documentation and delivery | M | 5 | all done | Thesis, demo, repro script |

**Mandatory path with live attacks: about 46 to 56 working days.** Without P2b (event-level only): about 38 to 46. With P6 and P7, add 8 to 10. Optional extras come after P8 if time remains.

Parallel-safe pairs (if two people): P1 with P2, and P6 with P3.
Note on ingestion auth: it is done in P2b (step 2b.4) because the demo bank and the lab client both need a service token. P6.3 then covers only rate and size limits and extra tests.
Platform: develop on Windows 11 (PowerShell). The VM (Ubuntu 24.04 recommended) is needed only for live attacks in P2b.

---

## Step checklists

### P0: Baseline and hygiene
- [x] 0.1 Windows toolchain: Python 3.12, Node, venv `backend\.venv-win`, and a private PostgreSQL cluster via `deploy/windows/pg-local.ps1` (port 5440). 2026-12-26. (`setup.ps1` as a whole not yet re-run end to end.)
- [x] 0.2 `pytest`: 25/25 pass after fixing the missing `blocked_ips` table (I8). 2026-12-26.
- [x] 0.3 Simulations run on a clean DB, 2026-12-26: A brute force 2 detections, B SQLi 3, C privilege abuse **0** (I7 confirmed), D transaction 1, E IPS block and unblock OK. Only E asserts; A to D print counts. `requests` was missing from requirements (fixed).
- [x] 0.4 `backend/requirements.lock` written (50 pins from `.venv-win`). 2026-12-26.
- [x] 0.5 Check `.env.example`, `.gitignore` and demo credentials (documented as demo only). `.env` is ignored and untracked; `.venv-win/` added. Demo-credential wording added to README and `.env.example`. 2026-12-26.
- [x] 0.6 Task runner: `tasks.ps1` verified 2026-12-26 (test, eval, lab, lint-frontend, build-frontend all exit 0; `start.ps1`, `stop.ps1`, `setup.ps1` also run end to end). `Makefile` still untested (Linux).
- [x] 0.7 GitHub Actions in `.github/workflows/ci.yml`: re-checked 2026-12-26 and added the missing `python seed.py` step (an empty CI database would have failed). Now installs from `requirements.lock`. First run green for backend and frontend, 2026-12-26 ([run](https://github.com/alokmevawala-git/bankShield/actions/runs/51862096536)).
- [x] 0.8 Tag `baseline-v0` on `f493661` (first commit with green CI). 2026-12-26.

### P1: Evaluation foundation
- [x] 1.1 Create `eval/` layout (`data/`, `metrics.py`, `run_eval.py`). 2026-12-26.
- [x] 1.2 Malicious payloads per rule: 270 author-written plus 536 public samples from SecLists, PayloadsAllTheThings and OWASP CRS (139 files, pinned commits, licences in `eval/external/licenses/`). `fetch_public.py`, `build_public.py`, `THIRD_PARTY_NOTICES.md`. 2026-12-26. Labels on the public part are source-asserted.
- [x] 1.3 Benign set with hard negatives (120 samples). 2026-12-26.
- [x] 1.4 Everything labeled (`id, text, field, label, category, technique, source, note`). 2026-12-26.
- [x] 1.5 60/20/20 stratified split, seed 1337, committed files and SHA256 hashes. 2026-12-26.
- [x] 1.6 Runner feeds samples through the real rule functions (payload rules are stateless, no DB). 2026-12-26.
- [x] 1.7 Metrics: precision, recall, F1, FPR, Wilson 95% CI, per rule and plain vs evasion. 2026-12-26.
- [x] 1.8 `eval/results/baseline.json` (train+val only) and an error list. 2026-12-26.
- [x] 1.9 Test split frozen by hash (`eval/data/splits/SHA256SUMS.json`) after the public corpus was merged; runner refuses it without `--final`; never evaluated. Near-duplicates are kept out of the test split (tested). 2026-12-26.

### P2: Event-level red-team lab
- [x] 2.1 Scenario YAML schema (campaign, steps, tactic, technique, offsets, jitter, value specs). 2026-12-26.
- [x] 2.2 `clock.py`: simulated clock and three speed profiles. 2026-12-26.
- [x] 2.3 `actors.py`: campaign compiler and benign generator (daily patterns, typos, transfers, analyst work, hard negatives). 2026-12-26.
- [x] 2.4 S1 to S5 wrapped as single-step campaigns. 2026-12-26.
- [x] 2.5 Campaigns C1 to C6 in YAML. 2026-12-26.
- [x] 2.6 `runner.py`: strict-order replay. Offline (SQLite) and live (HTTP to PostgreSQL) both produce detections, incidents and coverage. Verified 2026-12-26: all campaigns, fast, seed 1 give identical results (89 detections, 89 incidents, same event and rule pairs).
- [x] 2.7 Labels per event and `manifest.json` (args, git sha, versions, events hash). 2026-12-26.
- [x] 2.8 Offline replay uses a fresh in-memory DB each run. Live replay truncates only the event-derived tables (keeps users and seed data) and refuses any DB that is not local `bankshield` (tested). Documentation IP ranges verified by test. 2026-12-26.
- [x] 2.9 Tests: replay order, same seed gives identical output, different seed differs, labels never leak (14 lab tests pass). 2026-12-26.
- [x] 2.10 Coverage report per campaign step at 3 speeds (`lab/results/coverage_*_seed1.md`). 2026-12-26.
- [x] 2.11 Limitations section in `lab/README.md`. 2026-12-26.
- [x] 2.12 10 seeds at three speeds with 95% confidence intervals (`lab/multiseed.py`, `lab/results/multiseed_baseline.md`). C2 and C4 held out, with a flag guard and frozen hashes (`lab/holdout.py`). 2026-12-26.

### P2b: Demo bank and live red team (VM)
- [x] 2b.1 `demobank/` skeleton: FastAPI app, own database `demobank` with its own login, seed data, health endpoint, 127.0.0.1 binding (0.0.0.0 refused), banner, 8 tests. Database made by `pg-local.ps1 demobank`. 2026-12-26.
- [x] 2b.2 Bank endpoints and documented weaknesses (SQLi, no rate limit, path traversal, IDOR, no transfer limits, weak reset token), plus the `DEMOBANK_HARDENED` toggle and tests for both modes (`demobank/bank.py`, 38 new tests, also checked on PostgreSQL). 2026-12-26.
- [x] 2b.3 Event middleware: every request posts an event to BankShield (`demobank/events.py`, background queue, 16 new tests including an end-to-end attack through BankShield's real endpoint and rules). 2026-12-26.
- [x] 2b.4 Ingestion service token on `/api/v1/events` (moved from P6.3), used by the demo bank, the lab client and the simulations; created by `scripts/ingest_token.py`; 11 new tests. 2026-12-26.
- [x] 2b.5 `attacks/` scripts for C1 to C6 (`attacks/campaigns.py`, `attacks/run.py`) with a safety preflight, source-IP rotation and ground-truth labels in `attacks/out/`; 12 tests including a live C1 end-to-end through BankShield's real rules. 2026-12-26. Real two-server socket rehearsal deferred to 2b.8 (auto mode blocked launching it this session).
- [x] 2b.6 `deploy/linux` scripts: `_common.sh` helper plus `setup.sh`, `start.sh`, `stop.sh`, `reset.sh` (idempotent, repo-relative, private `.pgdata` cluster on 127.0.0.1:5440, `BIND_HOST` override, no Docker). Replaces `scripts/setup_backend_venv.sh` (I13). `bash -n` clean. 2026-12-26.
- [x] 2b.7 `deploy/windows` `setup.ps1`/`start.ps1`/`stop.ps1` extended for the demo bank (:8100, `DEMOBANK_HARDENED` toggle), new `reset.ps1`, root `SECURITY.md`, VM safety guide in README. Verified live on Windows: start/reset/stop and both health endpoints, hardened and vulnerable. 2026-12-26.
- [x] 2b.8 Fresh-VM rehearsal in an Ubuntu Server 24.04 VirtualBox VM (`BankShield-Lab`, BIOS, host-only + NAT, snapshot `clean-setup`): clone, `setup.sh`, `start.sh`, then all 6 campaigns over **real sockets** against the demo bank via `attacks/live_rehearsal.sh`, correlated with `attacks/correlate.py`. Result `attacks/results/live_vs_event.md` matches the event-level lab (C1/C2/C3 detected, C4/C5/C6 not — no rule yet). Cleared I16; fixed I17 (BIOS), I18 (openssh-server), I19 (PG socket dir), I20 (preflight grep). 2026-12-26.

### P3: Detections and hardening
- [x] 3.1 `backend/app/detection/normalizer.py` (percent, %u, overlong UTF-8, HTML entities, backslash escapes, NFKC, invisible characters; SQL, shell and path views; at most 5 decode rounds) and unit tests, including hostile-input timing. 2026-12-26.
- [x] 3.2 Evasion suite `eval/evasion.py` (20 decodable techniques, 7 that need evaluation), measured on the unchanged rules: `eval/results/evasion_before.json`. Uses train+val only. 2026-12-26.
- [x] 3.3 Normalizer wired into the 4 payload rules (`evasion_wired.json`), then the loose SQL and command patterns tightened on train (`evasion_after.json`, `p3_normalized.json`). 2026-12-26.
- [x] 3.4 ATT&CK tactic and technique for every rule name (`backend/app/detection/attack_tags.py`, checked on attack.mitre.org), returned by the detections API. Derived from the rule name, so no migration. 2026-12-26.
- [x] 3.5 Impossible-travel rule, small version (`rules/impossible_travel.py`, made-up locations in `ip_locations.json`, per-user last location), 10 tests, measured on C5 (`lab/results/multiseed_p35_p36.md`). No GeoIP database, by decision. 2026-12-26.
- [x] 3.6 Password-spraying rule (`rules/password_spraying.py`: many users per IP, many IPs per user, 24 h window), 10 tests, measured on C3 (`lab/results/multiseed_p36_spraying.md`, `spraying_thresholds.md`). The many-IPs-per-user check has unit tests only, no lab campaign. 2026-12-26.
- [x] 3.7 Structuring and mule fan-in rule (`rules/structuring.py`), tests, and new development campaign C7 with harmless look-alikes, run as its own stream (`lab/results/p3_thresholds.md`). Slow attacks and school fees are known limits. C4 was not used. 2026-12-26.
- [x] 3.8 Insider bulk-access rule (`rules/insider_bulk_access.py`: records per day, resources per hour), tests, measured on C6. 2026-12-26.
- [x] 3.9 P1 and P2 evaluations re-run, before and after in `lab/results/p3_before_after.md`. C2, C4 and the test split left for P8.6. 2026-12-26.
- [x] 3.10 Command injection recall on public payloads (G20, added by user decision): patterns widened on train only, look-alike tests, validation scored once. Public recall 0.08 to 0.69 on train+val, 0.63 on validation. 2026-12-26.

### P4: Correlation engine
- [x] 4.1 Entity extraction and indexing (user, IP, session, account).
- [x] 4.2 Detection graph with windowed entity-sharing edges.
- [x] 4.3 Tactic transition table and chain builder. The table is ours and had no measurable effect in the lab.
- [x] 4.4 Incident merge (one incident per chain), with a migration for the new fields.
- [x] 4.5 `GET /incidents/{id}/chain` and tests.
- [x] 4.6 Metrics: alert-to-incident ratio, chain precision and recall, time to first chain alert.
- [x] 4.7 Compare correlation against no correlation on C1 to C6 at all speeds. C1, C3, C5, C6, C7 and S1 to S5 only; C2 and C4 are held out until P8.6. Result: `lab/results/correlation.md`.
- [x] 4.8 Tune the window and transitions on a validation set of campaigns. Freeze them. Window 72 h, 2 shared weak entities, frozen. The transitions were compared on and off, not tuned.

### P5: Risk-based alerting
- [x] 5.1 Entity risk object with decay and tactic-diversity term.
- [x] 5.2 Chain-context factor in the explainable breakdown. It is stored and shown, but had no measurable effect.
- [x] 5.3 Tiered thresholds and a protected allow-list. Quarantine now needs alerts from two different events.
- [x] 5.4 Ablation per factor. Result: `lab/results/risk.md`.
- [x] 5.5 Weight and threshold sensitivity (rank stability, false-quarantine rate). Result: `lab/results/risk_tuning.md`.
- [x] 5.6 Low-and-slow comparison: per-event versus accumulated. RQ2 table in `lab/results/risk.md`; also compared with a simple count. C2 and C4 held out until P8.6.

### P6: Engineering hardening
- [x] 6.1 Fail-open / fail-closed policy, documented and tested (engine down, DB down). Done 2026-12-27 (`docs/12-failure-policy.md`).
- [x] 6.2 `X-Forwarded-For` trusted only from configured proxies, with tests. Done 2026-12-27 (`TRUSTED_PROXIES`).
- [x] 6.3 Rate limits, size limits and extra tests for ingestion (the service token itself is done in 2b.4). Done 2026-12-27 (`docs/05`, Limits for event senders).
- [x] 6.4 Analyst MFA (TOTP) and refresh-token rotation. Done 2026-12-27: required for all accounts, limits on guessing, lost-phone reset (`docs/04`).
- [x] 6.5 Log-injection and event-poisoning tests. Done 2026-12-27: seven weaknesses found and fixed (`docs/05`, Untrusted Text and Dates).
- [x] 6.6 CSF 2.0 names, PCI DSS clauses checked against the official PDF, RBI 2026 added. Done 2026-12-27 (`docs/13`; the PCI DSS text was read in a copy hosted by a university). ("immutable" was reworded in X2.)
- [x] 6.7 STRIDE threat model of the platform. Done 2026-12-27 (`docs/14`).
- [x] 6.8 CI security scans (`bandit`, `pip-audit`, `npm audit`). Done 2026-12-27 (`docs/14`, section 8).

### P7: Analyst console
- [x] 7.1 Chain graph view.
- [x] 7.2 Incident timeline.
- [x] 7.3 True/false-positive feedback and storage, plus a precision-over-time chart.
- [x] 7.4 Tactic tags on detections.
- [x] 7.5 Lab results page.
- [x] 7.6 Frontend lint and build in CI.
- [x] 7.7 Live charts in the console that update while the system runs: events and alerts over time, risk of the highest users and addresses with the ticket limit, tickets by true and false positive (needs 7.3). User's wish, 2026-12-27.

### P8: Rigor and experiments
- [x] 8.1 Run every experiment over 10 or more seeds, and compute confidence intervals. Done 2026-12-27: re-run on frozen code, identical. (Tuning runs have 5 seeds on purpose; the live VM run is one run.)
- [x] 8.2 Adaptive-attacker campaigns (slow down, rotate IPs, encode, stay under thresholds, reversed order). Done 2026-12-27: `lab/results/p8_adaptive.md`.
- [x] 8.3 Significance tests and precision-recall curves. Done 2026-12-27: `lab/results/p8_significance.md`. RQ1 shows no gain over grouping by source address.
- [x] 8.4 Threshold-sweep chart. Done 2026-12-27: `lab/results/p8_sweep.svg`.
- [x] 8.5 Load test: throughput and p95 latency, IPS on and off. Done 2026-12-27: `lab/results/p8_load.md`.
- [x] 8.6 Final run on frozen test split and frozen campaign seeds. Done once, 2026-12-27: `lab/results/p8_held_out.md`, `eval/results/p8_final_test.json`.
- [x] 8.7 Second version of the correlation rules, with additions for banking, beside version 1 (user's wish). Done 2026-12-27: `lab/results/p8_correlation_v2_final.md`, `CORRELATION_DESIGN.md`.

### P9: Documentation and delivery
- [x] 9.1 Thesis chapters (problem, related work, design, implementation). (2026-12-30)
- [x] 9.2 Evaluation chapter built from result files. (2026-12-30)
- [x] 9.3 Limitations, threats to validity, ethics statement. (2026-12-30)
- [x] 9.4 Conference-style paper draft: dropped, the user does not need it (2026-12-30).
- [x] 9.5 Traceability matrix and decision records. (2026-12-30)
- [x] 9.6 Demo script and backup recording. (2026-12-30)
- [x] 9.7 One-command reproducibility script. Update README. (2026-12-30)
- [x] 9.8 Fresh-clone rehearsal. Tag `final-v1`, the user agreed. (2026-12-30)

### Optional extras (after P8, if time remains)
- [ ] X1 CRS/ModSecurity comparison (RQ3)
- [x] X2 Tamper-evident audit log with external digest. Done 2026-12-27, before P6 at the user's request (`docs/06`, Tamper Evidence).
- [ ] X3 Suricata pcap replay and `eve.json` ingestion
- [ ] X4 OCSF export
- [ ] X5 Per-user behavior baselines
- [ ] X6 ML fraud detector

---

## Working rules
1. Set the phase to **In progress** in PROGRESS.md when you start it.
2. Commit small, with the step number in the message (for example `P2.5: add C1 campaign`).
3. Log problems in PROGRESS.md as soon as they appear.
4. A phase is done only when every exit criterion in PLAN.md is met. Record the date.
5. If time is short, cut in this order: extras, then P7, then P6, then P2b (live attacks fall back to event-level only, and the thesis says so). Do not cut P4, P5, P8 or P9.
6. Live attacks run only in the isolated VM against the demo bank. No Docker.
