# BankShield Implementation Roadmap (v2)

Work through phases **in order**. Details and exit criteria are in [PLAN.md](PLAN.md). Status is tracked in [PROGRESS.md](PROGRESS.md).
Priority: **M** = mandatory, **R** = recommended, **O** = optional. Effort is in rough focused working days.

| Order | Phase | Priority | Effort | Depends on | Key deliverable |
|---|---|---|---|---|---|
| 1 | P0 Baseline and hygiene | M | 1 to 2 | none | Green tests, CI, pinned deps |
| 2 | P1 Evaluation foundation | M | 3 to 4 | P0 | Labeled payload corpus, metrics runner, baseline results |
| 3 | P2 Event-level red-team lab | M | 5 to 6 | P0 | Labeled campaigns C1 to C6 at 3 speeds, replayer |
| 4 | P3 Detections and hardening | M | 6 to 7 | P1, P2 | Normalizer, 3 new detectors, evasion results |
| 5 | P4 Correlation engine | M | 8 to 10 | P2, P3 | Chains, merged incidents, RQ1 table |
| 6 | P5 Risk-based alerting | M | 4 to 5 | P4 | Accumulated risk, ablation, RQ2 table |
| 7 | P6 Engineering hardening | R | 4 to 5 | P0 (some parts P2) | Fail policy, XFF fix, ingestion auth, MFA, threat model |
| 8 | P7 Analyst console | R | 4 to 5 | P4 | Chain graph, timeline, feedback loop |
| 9 | P8 Rigor and experiments | M | 4 to 5 | P5 | Seeds and CIs, adaptive attacker, load test |
| 10 | P9 Documentation and delivery | M | 5 | all done | Thesis, paper draft, demo, repro script |

**Mandatory path: about 38 to 46 working days.** With P6 and P7, about 46 to 56. Optional extras come after P8 if time remains.

Parallel-safe pairs (if two people): P1 with P2, and P6 with P3.
Note on P6: the ingestion-auth change affects the lab's HTTP client, so do it after P2 and update the client in the same step.

---

## Step checklists

### P0: Baseline and hygiene
- [ ] 0.1 Set up the environment, install dependencies, start PostgreSQL.
- [ ] 0.2 Run `pytest` and record pass/fail.
- [ ] 0.3 Run `scripts/run_all_simulations.py` and record each scenario's result.
- [ ] 0.4 Freeze dependency versions.
- [ ] 0.5 Check `.env.example`, `.gitignore` and demo credentials (documented as demo only).
- [ ] 0.6 Add `Makefile` (`test`, `run`, `lab`, `eval`).
- [ ] 0.7 Add GitHub Actions (backend tests, frontend lint and build).
- [ ] 0.8 Tag `baseline-v0`.

### P1: Evaluation foundation
- [ ] 1.1 Create `eval/` layout (`data/`, `metrics.py`, `run_eval.py`).
- [ ] 1.2 Collect malicious payloads per rule. Record sources and licenses in `eval/DATA_SOURCES.md`.
- [ ] 1.3 Build the benign set including hard negatives.
- [ ] 1.4 Label everything (`id, text, field, label, category, source`).
- [ ] 1.5 Split 60/20/20 with a fixed seed. Commit the split files.
- [ ] 1.6 Runner that feeds samples through the real engine.
- [ ] 1.7 Metrics: precision, recall, F1, false-positive rate, confusion matrix per rule.
- [ ] 1.8 Save `eval/results/baseline.json`.
- [ ] 1.9 Freeze the test split.

### P2: Event-level red-team lab
- [ ] 2.1 Scenario YAML schema (campaign, steps, actor, tactic, technique, offsets, jitter).
- [ ] 2.2 `clock.py`: simulated clock and time dilation.
- [ ] 2.3 `actors.py`: attacker stage generators and the benign-user generator (daily patterns, typos, normal transfers, noise ratio).
- [ ] 2.4 Wrap S1 to S5 as single-step campaigns (regression).
- [ ] 2.5 Write campaigns C1 to C6 in YAML.
- [ ] 2.6 `runner.py`: strict timestamp-ordered replay, live (HTTP) and offline (in-process) modes.
- [ ] 2.7 `labels.py`: ground truth per event. `manifest.json` with seed, git sha, versions.
- [ ] 2.8 Test database reset between runs. Use documentation IP ranges only.
- [ ] 2.9 Test: replay order is correct, and the same seed gives identical output.
- [ ] 2.10 Coverage report: which stage of which campaign each existing rule detected.
- [ ] 2.11 Write the lab's limitations section.

### P3: Detections and hardening
- [ ] 3.1 `normalizer.py` and unit tests (with a decode loop limit).
- [ ] 3.2 Evasion suite. Measure the miss rate before normalization.
- [ ] 3.3 Wire the normalizer in, re-measure, fix new false positives.
- [ ] 3.4 Add tactic and technique tags to the 7 existing rules.
- [ ] 3.5 Impossible-travel rule (offline GeoIP, per-user last location) plus tests and lab campaign C5.
- [ ] 3.6 Password-spraying rule plus tests and lab campaign C3.
- [ ] 3.7 Structuring rule plus tests and lab campaign C4.
- [ ] 3.8 Insider bulk-access rule plus tests and lab campaign C6.
- [ ] 3.9 Re-run P1 and P2 evaluations and record the deltas.

### P4: Correlation engine
- [ ] 4.1 Entity extraction and indexing (user, IP, session, account).
- [ ] 4.2 Detection graph with windowed entity-sharing edges.
- [ ] 4.3 Tactic transition table and chain builder.
- [ ] 4.4 Incident merge (one incident per chain), with a migration for the new fields.
- [ ] 4.5 `GET /incidents/{id}/chain` and tests.
- [ ] 4.6 Metrics: alert-to-incident ratio, chain precision and recall, time to first chain alert.
- [ ] 4.7 Compare correlation against no correlation on C1 to C6 at all speeds.
- [ ] 4.8 Tune the window and transitions on a validation set of campaigns. Freeze them.

### P5: Risk-based alerting
- [ ] 5.1 Entity risk object with decay and tactic-diversity term.
- [ ] 5.2 Chain-context factor in the explainable breakdown.
- [ ] 5.3 Tiered thresholds and a protected allow-list.
- [ ] 5.4 Ablation per factor.
- [ ] 5.5 Weight and threshold sensitivity (rank stability, false-quarantine rate).
- [ ] 5.6 Low-and-slow comparison: per-event versus accumulated.

### P6: Engineering hardening
- [ ] 6.1 Fail-open / fail-closed policy, documented and tested (engine down, DB down).
- [ ] 6.2 `X-Forwarded-For` trusted only from configured proxies, with tests.
- [ ] 6.3 Ingestion authentication (service token), rate limits, size limits. Update the lab client.
- [ ] 6.4 Analyst MFA (TOTP) and refresh-token rotation.
- [ ] 6.5 Log-injection and event-poisoning tests.
- [ ] 6.6 CSF 2.0 names, PCI DSS clauses checked against the official PDF, "immutable" reworded.
- [ ] 6.7 STRIDE threat model of the platform.
- [ ] 6.8 CI security scans (`bandit`, `pip-audit`, `npm audit`).

### P7: Analyst console
- [ ] 7.1 Chain graph view.
- [ ] 7.2 Incident timeline.
- [ ] 7.3 True/false-positive feedback and storage, plus a precision-over-time chart.
- [ ] 7.4 Tactic tags on detections.
- [ ] 7.5 Lab results page.
- [ ] 7.6 Frontend lint and build in CI.

### P8: Rigor and experiments
- [ ] 8.1 Run every experiment over 10 or more seeds, and compute confidence intervals.
- [ ] 8.2 Adaptive-attacker campaigns (slow down, rotate IPs, encode, stay under thresholds).
- [ ] 8.3 Significance tests and precision-recall curves.
- [ ] 8.4 Threshold-sweep chart.
- [ ] 8.5 Load test: throughput and p95 latency, IPS on and off.
- [ ] 8.6 Final run on frozen test split and frozen campaign seeds.

### P9: Documentation and delivery
- [ ] 9.1 Thesis chapters (problem, related work, design, implementation).
- [ ] 9.2 Evaluation chapter built from result files.
- [ ] 9.3 Limitations, threats to validity, ethics statement.
- [ ] 9.4 Conference-style paper draft.
- [ ] 9.5 Traceability matrix and decision records.
- [ ] 9.6 Demo script and backup recording.
- [ ] 9.7 One-command reproducibility script. Update README.
- [ ] 9.8 Fresh-clone rehearsal. Tag `final-v1`.

### Optional extras (after P8, if time remains)
- [ ] X1 CRS/ModSecurity comparison (RQ3)
- [ ] X2 Tamper-evident audit log with external digest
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
5. If time is short, cut in this order: extras, then P7, then P6. Do not cut P4, P5, P8 or P9.
