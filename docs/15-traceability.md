# Appendix A: Traceability matrix

For every requirement of the thesis (Section 3.1) and every research question: where it is built, which tests check it, and which file holds the evidence. The test `eval/tests/test_documents.py` fails if a path named here does not exist.

**Lab results come from generated events, not from an attack on a real bank application. The same author wrote the attacks and the rules.**

## Requirements

| ID | Requirement | Code | Tests | Evidence |
|---|---|---|---|---|
| R1 | Receive events with authentication, lose none silently | `backend/app/api/v1`, `backend/app/detection/engine.py`, `backend/app/core/limits.py`, `demobank` | `backend/tests/test_ingest_auth.py`, `backend/tests/test_ingest_limits.py`, `backend/tests/test_poisoning.py`, `demobank/tests/test_events.py` | `docs/14-threat-model.md`, `lab/results/p8_load.md` |
| R2 | Detect known attacks with rules that explain themselves | `backend/app/detection/rules`, `backend/app/detection/normalizer.py`, `backend/app/detection/attack_tags.py` | `backend/tests/test_rule_quality.py`, `backend/tests/test_normalizer.py`, `backend/tests/test_password_spraying.py`, `backend/tests/test_impossible_travel.py`, `backend/tests/test_structuring.py`, `backend/tests/test_insider_bulk_access.py` | `eval/results/p8_final_test.json`, `lab/results/multiseed_p8.md`, `improvement/WEB_FALSE_ALARMS.md` |
| R3 | Group alerts of one attack into one incident and show its steps | `backend/app/correlation` | `backend/tests/test_correlation.py`, `backend/tests/test_correlation_v2.py`, `backend/tests/test_correlation_postgres.py`, `backend/tests/test_correlation_machines.py` | `lab/results/correlation.md`, `lab/results/p8_correlation_v2_final.md` |
| R4 | Accumulate risk and open a ticket for slow attacks | `backend/app/risk` | `backend/tests/test_risk.py`, `backend/tests/test_risk_postgres.py`, `backend/tests/test_risk_machines.py` | `lab/results/risk.md`, `lab/results/p8_significance.md` |
| R5 | Block only on solid evidence, never a shared address | `backend/app/services/ips_service.py`, `backend/app/core/middleware.py` | `backend/tests/test_ids_ips.py`, `backend/tests/test_client_address.py`, `demobank/tests/test_blocklist.py` | `lab/results/p8_load.md`, `attacks/results/live_p7.md` |
| R6 | Work on incidents, with roles, second factor and a complete record | `backend/app/auth`, `backend/app/services`, `frontend/src/views` | `backend/tests/test_auth.py`, `backend/tests/test_incidents_and_risk.py`, `backend/tests/test_audit_coverage.py`, `backend/tests/test_console_api.py` | `docs/04-auth-and-rbac.md`, `docs/13-compliance-mapping.md` |
| R7 | Notice changes to the audit log | `backend/app/audit`, `scripts/audit_log.py` | `backend/tests/test_audit_chain.py`, `backend/tests/test_audit_monitor.py` | `scripts/audit_tamper_demo.py`, `docs/06-incident-response-and-audit-logging.md` |
| R8 | Keep working in a defined way when a part fails | `backend/app/main.py`, `backend/app/core` | `backend/tests/test_failures.py`, `backend/tests/test_health.py` | `docs/12-failure-policy.md` |
| R9 | Make every reported result repeatable | `lab`, `eval`, `scripts/reproduce.py`, `scripts/thesis.py` | `lab/tests/test_lab.py`, `lab/tests/test_multiseed.py`, `eval/tests/test_eval.py`, `eval/tests/test_documents.py` | `lab/results`, `eval/results` |

## Research questions

| Question | Code of the experiment | Tests | Result files | Thesis |
|---|---|---|---|---|
| RQ1, version 1 | `lab/correlation_eval.py`, `eval/significance.py` | `backend/tests/test_correlation.py`, `eval/tests/test_significance.py` | `lab/results/correlation.json`, `lab/results/p8_significance.json` | 5.4 |
| RQ1, version 2 | `lab/correlation_v2.py` | `lab/tests/test_correlation_v2.py`, `backend/tests/test_correlation_v2.py` | `lab/results/p8_correlation_v2_final.json` | 5.7 |
| RQ2 | `lab/risk_eval.py`, `eval/significance.py` | `backend/tests/test_risk.py`, `eval/tests/test_significance.py` | `lab/results/risk.json`, `lab/results/p8_significance.json` | 5.8 |
| Attackers who adapt | `lab/p8_eval.py`, `eval/evasion.py` | `lab/tests/test_adaptive.py` | `lab/results/p8_adaptive.json`, `eval/results/evasion_p8_path.json` | 5.5 |
| Held-out campaigns | `lab/p8_eval.py`, `lab/holdout.py` | `lab/tests/test_multiseed.py` | `lab/results/p8_held_out.json`, `lab/results/multiseed_p8_final.json` | 5.6 |
| Payload texts, test split | `eval/run_eval.py` | `eval/tests/test_eval.py`, `eval/tests/test_public.py` | `eval/results/p8_final_test.json` | 5.3 |
| Public web traffic | `eval/wcp_false_alarms.py` | `eval/tests/test_wcp.py` | `eval/results/wcp_false_alarms.json` | 5.11 |
| Recorded attacks, grouping | `eval/ait_ads_eval.py` | `eval/tests/test_ait_ads.py` | `eval/results/ait_ads_final.json` | 5.9 |
| Recorded attacks, order | `eval/ait_ads_risk.py` | `eval/tests/test_ait_ads_risk.py` | `eval/results/ait_ads_risk_final.json` | 5.10 |
| Load | `scripts/load_test.py` | `lab/tests/test_load_test.py` | `lab/results/p8_load.json` | 5.11 |
| Live attacks (isolated VM, deliberately weak target) | `attacks`, `demobank` | `attacks/tests/test_attacks.py`, `attacks/tests/test_detection_e2e.py` | `attacks/results/live_p7.md`, `attacks/results/live_vs_event.md` | 5.12 |
| RQ3, comparison with OWASP CRS | Not done | | | 6.7 |

## Tests on 30 December 2026

All of these passed, in the project and in a fresh copy of it.

| Part | Folder | Tests |
|---|---|---:|
| Server | `backend/tests` | 715 |
| Lab and evaluation | `lab/tests`, `eval/tests` | 99 |
| Demo bank and attack scripts | `demobank/tests`, `attacks/tests` | 120, and 1 that does not apply on Windows |
| Console | `frontend/test` | 12 |
