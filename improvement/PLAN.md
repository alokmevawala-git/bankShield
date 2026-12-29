# BankShield Improvement Plan (v2)

> Supersedes v1. Companion files: [ROADMAP.md](ROADMAP.md) (order of work), [PROGRESS.md](PROGRESS.md) (tracker), [RESEARCH_AND_ADDONS.md](RESEARCH_AND_ADDONS.md) (sources and rationale).
> Constraint: **software only**. No hardware, no real bank data, no paid services, no Docker.
> Platform: develop natively on Windows 11 (PowerShell). Live attacks run in an isolated VM against a demo bank. The event-level lab needs no second OS.

## 1. Thesis in one paragraph
BankShield's 7 detection rules work independently. The contribution is a **temporal correlation layer** that links detections by entity and time into attack chains, plus **risk-based alerting** where risk accumulates per entity. Both are evaluated on an **event-level red-team lab** that replays labeled multi-stage campaigns, including slow ones, mixed with benign noise.

**Research questions**
- **RQ1.** Does entity-linked correlation reduce analyst workload (alerts per incident) without losing multi-stage campaigns?
- **RQ2.** Does per-entity accumulated risk catch low-and-slow campaigns that per-event thresholds miss?
- **RQ3 (optional).** How does BankShield's payload detection compare with OWASP CRS on the same corpus?

## 2. The four improvement groups (plus the lab)
| Group | Content | Phase |
|---|---|---|
| **Lab** | Event-level red-team lab: labeled campaigns, simulated clock, benign noise | P2 |
| **Live target** | Vulnerable demo bank, scripted live attacks, one-clone VM setup scripts | P2b |
| **1. Detections and behavior** | Impossible travel, password spraying, structuring, evasion hardening | P3 |
| **Core research** | Correlation engine, risk-based alerting | P4, P5 |
| **2. Engineering** | Fail-open/closed policy, `X-Forwarded-For` fix, ingestion auth, analyst MFA, compliance text fixes | P6 |
| **3. Analyst console** | Attack-chain graph, incident timeline, true/false-positive feedback loop | P7 |
| **4. Rigor** | Repeated runs with confidence intervals, adaptive-attacker experiment, significance tests | P8 |
| Foundation | Baseline, CI, labeled payload corpus, metrics runner | P0, P1 |
| Delivery | Thesis, demo, reproducibility package | P9 |

## 3. Facts about the current code that shape this plan
Checked in the repository on 2026-12-26.
- `POST /api/v1/events` accepts a client-supplied `timestamp`, and rules compare against `event.timestamp`. **A simulated clock is therefore possible without changing the rules**, provided events are sent in time order.
- There is no real banking API (no transfer or account endpoints). The P2 lab can only generate events. A demo bank (P2b, decided 2026-12-26) will be the live target.
- The old helper scripts (`scripts/*.sh`) assume WSL and hard-code `/home/alok/Project`, and `start_backend.sh` binds `0.0.0.0`. They are replaced by `deploy/` scripts.
- The five `scripts/sim_*.py` only send HTTP to 127.0.0.1:8000. Attack strings are text in JSON fields and are never executed.
- The ingestion endpoint has no authentication dependency, and `process_security_event` runs inline even though the docstring says "asynchronously". Anyone who can reach the API can inject events (event poisoning).
- The IPS middleware trusts the first `X-Forwarded-For` value, so a client can choose its own IP.
- Rules are Python functions, and the README says the 25 tests pass, but that is **unverified** until P0.

## 4. Principles
1. Measure before and after. Every phase reports numbers against the P1 and P2 baselines.
2. Freeze the test set before tuning. Tune on train and validation only.
3. Report failures and limitations honestly. Missed attacks are findings.
4. One phase at a time. A phase is done only when its exit criteria are met and PROGRESS.md is updated.
5. Existing tests must keep passing after every phase.
6. The lab uses documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Live attacks target only the demo bank inside the isolated VM (host-only network, snapshot before each run, no shared folders, no bridged adapter).
7. Keep code and scripts OS-neutral (`pathlib`, no hard-coded home paths). Bind services to 127.0.0.1 unless a VM host-only adapter is configured.

## 5. Phase details

### P0: Baseline and hygiene (1 to 2 days)
- Set up the Windows toolchain (Python 3.12, PostgreSQL 16, Node 22 LTS via `winget`), a new venv at `backend\.venv-win`, run `pytest` and the 5 simulation scenarios, and record real results.
- Pin dependencies (`backend/requirements.lock`). Check `.env.example` and `.gitignore`. Add a task runner: `tasks.ps1` for Windows and the `Makefile` for Linux and CI, both with `test`, `run`, `lab`, `eval`.
- Add GitHub Actions (ubuntu-latest): backend tests with a PostgreSQL service, frontend lint and build.
- Tag `baseline-v0`.
- **Exit:** a fresh clone reaches green tests with documented commands.

### P1: Evaluation foundation (3 to 4 days)
- `eval/` with loaders, `metrics.py` (precision, recall, F1, false-positive rate, per-rule confusion matrix) and `run_eval.py`.
- Labeled payload corpus for SQLi, command injection, path traversal and scanners, from public lists with licenses recorded. Include benign hard negatives (for example "O'Brien", "select a seat").
- Fixed-seed 60/20/20 split, committed. Freeze the test split.
- Run the real engine on it and save `eval/results/baseline.json`.
- **Exit:** `make eval` prints a per-rule table and writes a result file.

### P2: Event-level red-team lab (5 to 6 days)
**What it is:** a generator and replayer of labeled event streams. It is not an attack on a live bank app (live attacks are P2b). It runs on Windows with plain Python and needs no second OS. It is the source of the reproducible thesis numbers.

**Layout**
```
lab/
  scenarios/        campaign definitions (YAML)
  clock.py          simulated clock and time dilation
  actors.py         attacker and benign-user generators
  runner.py         replays events in time order to /api/v1/events (live) or in-process (offline)
  labels.py         writes ground truth
  run_campaigns.py  entry point: seed, scenario set, speed profile, noise ratio
  out/<run_id>/     events.jsonl, labels.json, manifest.json (seed, git sha, versions)
```
**Campaign set (v1)**
| ID | Campaign | Stages (ATT&CK tactic) |
|---|---|---|
| C1 | Account takeover and fraud | recon, credential stuffing, successful login, privilege abuse, large transfer |
| C2 | Web exploitation | scanning, SQLi, command injection, path traversal |
| C3 | Password spraying | many IPs, few passwords, many users |
| C4 | Structuring | many transfers just under the limit, fan-in to a mule account |
| C5 | Impossible-travel takeover | login from two distant locations, then a transfer |
| C6 | Insider bulk access | off-hours audit and data access by a privileged account |
| S1 to S5 | The existing scenarios, wrapped as single-step campaigns | regression baseline |

**Speed profiles:** `fast` (minutes), `normal` (hours), `low-and-slow` (days). Implemented by timestamping events with the simulated clock, not by sleeping.
**Benign generator:** users with daily patterns, mistyped passwords, normal transfers, and a configurable noise ratio.
**Ground truth:** every event carries `campaign_id`, `step_id`, `tactic`, `technique` or `null` for benign.
**Isolation:** a separate test database reset between runs, fixed seeds, replay in strict timestamp order.
**Stated limitations (goes in the thesis):** the IPS middleware sees only the lab's own source address, not the fake `source_ip` values in event bodies, and payload rules see text in event fields, not real HTTP bodies. Both are acceptable for the correlation questions. P2b adds real HTTP traffic against a demo bank as a realism check.
- **Exit:** `make lab` produces a labeled dataset for all campaigns at all three speeds, replays it into a clean database, and a report shows which stages each existing rule detected.

### P2b: Demo bank and live red team in a VM (8 to 10 days)
**What it is:** a small, intentionally vulnerable bank (the attack target), scripted live attacks, and setup scripts so one `git clone` plus one script prepares a VM. No Docker. Priority: mandatory for live attack tests, after P2 and before P3 (so new detectors can be tried on live traffic). Event-level results stay the headline; live results are the realism check.

**Layout**
```
demobank/        FastAPI app, own PostgreSQL database `demobank`, seed data (fake users and accounts)
attacks/         live attack scripts for C1 to C6, plus optional sqlmap/hydra wrappers; writes ground-truth labels to attacks/out/
deploy/linux/    setup.sh, start.sh, stop.sh, reset.sh   (Ubuntu 24.04, primary)
deploy/windows/  setup.ps1, start.ps1, stop.ps1, reset.ps1
SECURITY.md      states that demobank is deliberately vulnerable
```
**Demo bank:** endpoints for login, accounts, balance, transfer, statement search, statement download, admin user list, password reset. Documented weaknesses, each tagged with a CWE and a campaign: SQL injection (statement search), no login rate limit (brute force, spraying), path traversal (download), IDOR (account id), no transfer limits (structuring), predictable reset token. `DEMOBANK_HARDENED=true` switches them off for a before and after comparison. A middleware posts every request as an event to BankShield `/api/v1/events` with a service token. This pulls the ingestion-authentication work (P6.3) forward into P2b. Binds to 127.0.0.1 by default, with `LISTEN_HOST` for the VM host-only adapter, and prints a loud "intentionally vulnerable" banner.
**Setup scripts:** idempotent. Install runtimes (apt or winget), create database roles and databases, create venvs, install pinned requirements and `npm ci`, generate demo secrets into `.env`, migrate and seed, then print a checklist. `start` launches BankShield (8000), demobank (8100) and the frontend (5173) with logs in `./run/`. `reset` reseeds both databases and clears IP blocks.
**VM safety rules:** host-only network, no bridged adapter, no shared folders, snapshot before each campaign, attack only the demo bank, never real targets. Windows 11 Home has no Hyper-V, so use VMware Workstation or VirtualBox. Record these in the README and the ethics statement.
**Decided:** VirtualBox (Q6), a new Ubuntu Server 24.04 64-bit VM (Q7; no desktop, so the console is opened from the host through an SSH tunnel), public GitHub repo (Q8).
- **Exit:** on a fresh VM snapshot, clone, setup and start give three healthy services in one go, a live C1 attack produces detections and an incident in the console, `reset` returns a clean state, and the same is rehearsed once with the Windows scripts. A table compares live and event-level detections for C1 to C6.

### P3: Detections and hardening (6 to 7 days)
- **Normalizer** (iterative URL-decode, HTML entities, NFKC, case-fold, comment and whitespace stripping) and an **evasion suite**. Measure the miss rate before and after on the P1 test split.
- **New detectors:** impossible travel (small version, decided 2026-12-26: a made-up location table for the lab ranges, per-user last location; no GeoIP database), password spraying (distinct users per IP and distinct IPs per user across a window), structuring (count and total of just-under-limit transfers, mule fan-in). C2 and C4 are held out (P2.12), so the structuring rule is developed on a new campaign and C4 is only used for the final check.
- Each new rule gets a tactic tag, unit tests with positive and negative samples, and a lab campaign that exercises it.
- **Exit:** new rules detect their campaign stages in the lab, evasion recall improves, and the false-positive rate on benign data is reported.

### P4: Temporal correlation engine (8 to 10 days)
- **Entity extraction:** user, source IP, session, target account. Normalize and index them.
- **Detection graph:** nodes are detections, edges link shared entities within a time window.
- **Chain model:** each rule maps to an ATT&CK tactic. Allowed tactic transitions follow a kill-chain order (in the spirit of Wilkens et al.). A chain is a path with plausible transitions.
- **Incident merge:** one incident per chain, with member detections, tactics seen, first-seen and last-seen. Replace duplicate tickets.
- **Outputs and API:** `GET /incidents/{id}/chain`.
- **Metrics:** alert-to-incident ratio, chain precision and recall against lab labels, time to first chain alert, and results by speed profile.
- **Exit:** the correlation versus no-correlation comparison table exists for C1 to C6 (this answers RQ1).

### P5: Risk-based alerting (4 to 5 days)
- Per-entity risk object accumulating detection risk, with time decay and a tactic-diversity term (modeled on Splunk RBA).
- Keep the explainable factor breakdown. Chain context becomes a new factor.
- Tiered thresholds: ticket, escalate, quarantine. Quarantine requires entity-level evidence, not one event, and keep a protected allow-list.
- **Ablation:** remove each factor. **Sensitivity:** vary weights and thresholds, report rank stability and the false-quarantine rate.
- **Exit:** a low-and-slow detection-rate comparison, per-event versus accumulated (this answers RQ2).

### P6: Engineering hardening (4 to 5 days)
- **Fail policy:** define and test what happens if the engine or database is down (the IPS should fail open for unknown clients and keep its cached deny list). Document the decision.
- **`X-Forwarded-For`:** trust it only from configured proxy addresses.
- **Ingestion authentication:** require a service token on `/events`, with rate limiting and payload size limits. Update the lab to use it.
- **Analyst MFA (TOTP)** and refresh-token rotation.
- **Log-injection and event-poisoning tests.**
- **Compliance and wording fixes:** CSF 2.0 names (`PR.AA`, `GV`, `RS.MA`), verify PCI DSS clauses against the official PDF, rename "immutable" to "tamper-evident" (or build the hash chain).
- **Exit:** each item has a test, and a short threat-model document (STRIDE) covers the platform itself.

### P7: Analyst console (4 to 5 days)
- **Attack-chain graph** view and an incident timeline, driven by `GET /incidents/{id}/chain`.
- **Feedback loop:** mark an incident true or false positive. Store it, and report precision over time.
- ATT&CK tactic tags shown on detections.
- Lab results page showing the saved evaluation tables.
- **Live charts** that update while the system runs: events and alerts over time, highest risk scores against the ticket limit, and precision over time. They show the running system; the lab charts of P8 stay fixed.
- **Exit:** a demo path from a lab campaign to a visual chain in the console.

### P8: Rigor and experiments (4 to 5 days)
- Repeat every lab experiment over at least 10 seeds. Report means with confidence intervals.
- **Adaptive-attacker experiment:** attackers that slow down, rotate IPs, encode payloads, or stay under thresholds. Report how detection degrades, and what correlation recovers.
- Significance test when comparing configurations. Precision-recall curves and the threshold-sweep chart.
- Load test of ingestion (throughput and p95 latency, with and without the IPS).
- **Two versions of the correlation rules** (added 2026-12-27): version 1 as evaluated, version 2 with additions for banking, compared once on new held-out attacks.
- **Exit:** every claim in the thesis maps to a result file.

### P9: Documentation and delivery (5 days)
- Thesis chapters (no conference paper, user's decision of 2026-12-30), a traceability matrix (requirement to test to evidence), short architecture decision records.
- A 10-minute demo script, a backup recording, and a one-command reproducibility script.
- Updated README that matches what was built, including limitations.
- **Exit:** a fresh-clone rehearsal passes.

### Optional extras (cut first)
CRS/ModSecurity comparison (RQ3, easiest on Linux or WSL, or IIS on Windows), tamper-evident audit log with an external digest, Suricata ingestion, OCSF export, per-user behavior baselines (UEBA), ML fraud detector.

## 6. Risks
| Risk | Impact | Mitigation |
|---|---|---|
| Correlation shows no gain on the lab data | High | Report it. Check whether the lab chains are realistic, and add slower variants where correlation should matter. |
| Lab is "too easy" because the author wrote both sides | High | Held-out campaigns written after detectors are frozen, plus the adaptive-attacker experiment. State it as a threat to validity. |
| Time overrun | High | Mandatory: P0 to P5, P8, P9. P2b is needed for live attacks. Next: P6 and P7. Extras last. |
| Vulnerable demo bank exposed beyond the VM | High | Host-only network, 127.0.0.1 binding by default, loud banner, `SECURITY.md`, throwaway data only. |
| Live results differ from event-level results | Medium | Report both, and explain the gap (threats to validity). |
| Setup scripts break on a fresh VM | Medium | Idempotent scripts, fresh-VM rehearsal as a P2b exit criterion. |
| Tuning on the test set | High | Frozen splits and frozen campaign seeds for the final run. |
| Event-ordering bugs in replay | Medium | Strict timestamp ordering, with a test that checks the replayed order. |

## 7. Definition of done
- P0 to P5, P8 and P9 meet their exit criteria, and P6 and P7 are done or explicitly skipped with a reason.
- `make test`, `make lab` and `make eval` (or the `tasks.ps1` equivalents on Windows) pass on a fresh clone, and the P2b VM setup works from one clone and one script.
- RQ1 and RQ2 each have a result table with confidence intervals.
- Limitations are documented, and PROGRESS.md has no open blocking issues.
