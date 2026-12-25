# BankShield Improvement: Progress Tracker (v2)

> Update this file at the end of every working session.
> Plan: [PLAN.md](PLAN.md) | Order: [ROADMAP.md](ROADMAP.md) | Sources: [RESEARCH_AND_ADDONS.md](RESEARCH_AND_ADDONS.md)

**Last updated:** 2026-12-26
**Overall progress:** 0 of 10 phases done

---

## 0. Next session brief

> Rewritten at the end of every session. A new session reads this first.

| Field | Value |
|---|---|
| Written on | 2026-12-26 |
| Exact next step | P0 step 0.1: set up the environment (PostgreSQL, Python venv, Node) and run `pytest` |
| Commands to run first | In WSL: `cd backend && .venv/bin/pytest tests/ -v`, then `python scripts/run_all_simulations.py` (see the README) |
| Files changed last session | `improvement/*`, `CLAUDE.md` (no code changes yet) |
| Half-finished work | None |
| Needs from the user | Submission deadline (Q1), GeoIP choice (Q3), the temporal-correlation design document (Q5) |
| Warnings | README claims (25 tests pass) are unverified. Do not tune on the frozen test split once it exists. The Windows shell here has no Python, so run project commands in WSL. |

---

## 1. Current stage

| Field | Value |
|---|---|
| Current phase | **P0: Baseline and hygiene** |
| Current step | 0.1 Set up the environment |
| Status | Not started |
| Next action | Start PostgreSQL, install dependencies, run `pytest` and record the real baseline |
| Blocked? | No |

---

## 2. Phase status

Status values: Not started, In progress, Blocked, Done, Skipped (give a reason).

| Phase | Priority | Status | Started | Finished | Notes |
|---|---|---|---|---|---|
| P0 Baseline and hygiene | M | Not started | | | |
| P1 Evaluation foundation | M | Not started | | | |
| P2 Event-level red-team lab | M | Not started | | | |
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

*(Add one line per finished step: `P2.5 [date]: what was done, result file or commit.`)*

---

## 4. Issues faced

| ID | Date | Phase | Issue | Impact | Status | Resolution |
|---|---|---|---|---|---|---|
| | | | | | | |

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
| G10 | No banking API, so the lab can only generate events | Checked | P2 (state limitation) | Medium |
| G11 | IPS blacklist is in memory only | Reported | P6 / extras | Medium |
| G12 | NIST mapping uses CSF 1.1 names (`PR.AC`) | Reported | P6 | Medium |
| G13 | Audit log described as "immutable" | Reported | P6 / X2 | Medium |
| G14 | No benchmarks (throughput, latency) | Checked | P8 | Medium |
| G15 | Limitations and threats to validity not documented | Checked | P9 | Medium |

### Open questions
| ID | Question | Needed by | Decision |
|---|---|---|---|
| Q1 | Submission deadline? It decides whether P6, P7 and extras fit. | Now | |
| Q2 | Will a thin demo bank API be added later to make the lab a true red team? | After P4 | |
| Q3 | Which GeoIP source for impossible travel (offline GeoLite2 license terms)? | P3 start | |
| Q4 | Which RBI direction applies, and what do its SOC rules say? | P6 | |
| Q5 | Is the design document for temporal correlation available to base P4 on? | P4 start | |

---

## 6. Metrics tracker (fill in as phases complete)

| Metric | Baseline | Latest | Target |
|---|---|---|---|
| pytest passed / total | ? / 25 | | 25 / 25 |
| Simulation scenarios passing | ? / 5 | | 5 / 5 |
| SQLi recall / false-positive rate (test split) | | | |
| Command injection recall | | | |
| Path traversal recall | | | |
| Evasion-suite recall | | | |
| Lab: stages detected (C1 to C6) | | | |
| Alerts per incident (no correlation) | | | |
| Alerts per incident (with correlation) | | | |
| Chain precision / recall | | | |
| Low-and-slow detection rate (per-event) | | | |
| Low-and-slow detection rate (accumulated risk) | | | |
| False-quarantine rate on benign users | | | |
| Ingestion throughput (events/s) | | | |
| Detection latency p95 (ms) | | | |

---

## 7. Decision log

| Date | Decision | Reason |
|---|---|---|
| 2026-12-26 | Thesis contribution is temporal correlation plus risk-based alerting. ML is optional. | Matches the designed architecture slide and the alert-correlation research. |
| 2026-12-26 | The red-team lab is event-level (it generates labeled events). | No banking API exists. A thin demo API may come later (Q2). |

---

## 8. Session log

| Date | Phase and steps | What was done | Time spent |
|---|---|---|---|
| 2026-12-26 | Planning | Review, research, plan v2 with event-level lab | |
