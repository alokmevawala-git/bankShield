# P3 before and after (step 3.9)

Share of attack events detected, mean over 10 seeds (95% t interval; none means every seed gave the same value).

- **Event-level lab only.** The author wrote the campaigns and the rules, and the rules were tuned on these campaigns. This is not evidence of accuracy on real attacks.
- Development campaigns and train+val only. C2, C4 and the frozen test split were not run.
- Sources: `multiseed_baseline.json`, `multiseed_p35_p36.json`, `multiseed_p3_final.json`; in `eval/results/`: `baseline.json`, `p3_final.json`, `evasion_before.json`, `evasion_p3_final.json`.

## Lab campaigns (P2)

| Campaign | Speed | Before P3 | After 3.6 | After 3.8 |
|---|---|---|---|---|
| C1 | fast | 75.0% | 77.0% (75.1% to 78.8%) | 77.0% (75.1% to 78.8%) |
| C1 | normal | 35.0% | 36.0% (34.5% to 37.5%) | 36.0% (34.5% to 37.5%) |
| C1 | low-and-slow | 35.0% | 35.0% | 35.0% |
| C3 | fast | 20.6% (16.6% to 24.6%) | 60.2% (59.2% to 61.3%) | 60.2% (59.2% to 61.3%) |
| C3 | normal | 0.0% | 60.1% (58.9% to 61.4%) | 60.1% (58.9% to 61.4%) |
| C3 | low-and-slow | 0.0% | 20.4% (16.6% to 24.1%) | 20.4% (16.6% to 24.1%) |
| C5 | fast | 0.0% | 25.0% | 25.0% |
| C5 | normal | 0.0% | 7.5% (0.0% to 16.1%) | 7.5% (0.0% to 16.1%) |
| C5 | low-and-slow | 0.0% | 0.0% | 0.0% |
| C6 | fast | 0.0% | 0.0% | 86.6% (84.4% to 88.7%) |
| C6 | normal | 0.0% | 0.0% | 86.9% (84.6% to 89.2%) |
| C6 | low-and-slow | 0.0% | 0.0% | 86.6% (84.4% to 88.7%) |
| S1 | fast | 52.5% (48.7% to 56.3%) | 52.5% (48.7% to 56.3%) | 52.5% (48.7% to 56.3%) |
| S1 | normal | 0.0% | 0.0% | 0.0% |
| S1 | low-and-slow | 0.0% | 0.0% | 0.0% |
| S2 | fast | 100.0% | 100.0% | 100.0% |
| S2 | normal | 100.0% | 100.0% | 100.0% |
| S2 | low-and-slow | 100.0% | 100.0% | 100.0% |
| S3 | fast | 0.0% | 0.0% | 0.0% |
| S3 | normal | 0.0% | 0.0% | 0.0% |
| S3 | low-and-slow | 0.0% | 0.0% | 0.0% |
| S4 | fast | 100.0% | 100.0% | 100.0% |
| S4 | normal | 100.0% | 100.0% | 100.0% |
| S4 | low-and-slow | 100.0% | 100.0% | 100.0% |
| S5 | fast | 100.0% | 100.0% | 100.0% |
| S5 | normal | 100.0% | 100.0% | 100.0% |
| S5 | low-and-slow | 100.0% | 100.0% | 100.0% |
| C7 (own stream) | fast | not run | 0.0% (rules 3.7 and 3.8 switched off) | 70.0% |
| C7 (own stream) | normal | not run | 0.0% (rules 3.7 and 3.8 switched off) | 70.0% |
| C7 (own stream) | low-and-slow | not run | 0.0% (rules 3.7 and 3.8 switched off) | 0.0% |

## Benign events flagged, all speeds and seeds together

| Stream | Before P3 | After 3.6 | After 3.8 | Rules (after 3.8) |
|---|---|---|---|---|
| development | 542 of 23,553 | 27 of 23,553 | 360 of 23,553 | `INSIDER_BULK_ACCESS` 333, `IMPOSSIBLE_TRAVEL` 27 |
| development (C7 only) | not run | 0 of 9,122 | 80 of 9,122 | `MULE_FAN_IN_SUSPECTED` 80 |

- `INSIDER_BULK_ACCESS`: ordinary reads by `analyst` made while the insider was misusing the same account. With the attack removed, neither signal flags any of the 688 ordinary analyst reads (`p3_thresholds.md`).
- `MULE_FAN_IN_SUSPECTED`: school fees paid by several customers to one account. They look the same as mule payments, so the rule cannot tell them apart. This look-alike was put into C7 on purpose. Utility bills and a customer with two large purchases were not flagged.
- `IMPOSSIBLE_TRAVEL`: the real user logging in after an attacker (known since 3.5).

## Payload rules (P1), train+val

| Rule | Recall before | Recall after | FPR before | FPR after |
|---|---|---|---|---|
| `SQL_INJECTION_INDICATOR` | 0.594 | 0.616 | 0.155 | 0.010 |
| `COMMAND_INJECTION_EXPLOIT` | 0.257 | 0.277 | 0.031 | 0.000 |
| `PATH_TRAVERSAL_INDICATOR` | 0.444 | 0.505 | 0.000 | 0.000 |
| `NETWORK_RECON_SCANNER` | 0.800 | 0.850 | 0.000 | 0.000 |
| Any rule | 0.504 | 0.525 | 0.186 | 0.010 |
| Any rule, disguised samples | 0.411 | 0.607 | | |

The P1 numbers equal those after 3.3: the new rules read event history, not payload text. The drop in false positives is partly in-sample, because the patterns were tightened on the train benign text (G21).

## Evasion suite, share of caught payloads that escape once disguised (train+val)

| Technique group | Attack type | Before | After |
|---|---|---|---|
| decodable | sqli | 48.7% | 0.1% |
| decodable | cmdi | 87.0% | 1.6% |
| decodable | path | 77.0% | 0.2% |
| decodable | scanner | 50.0% | 0.0% |
| needs_evaluation | sqli | 33.6% | 37.9% |
| needs_evaluation | cmdi | 94.0% | 94.2% |
| needs_evaluation | path | 70.3% | 52.3% |
| needs_evaluation | scanner | 100.0% | 100.0% |

## Added later: step 3.10, command injection rule

The tables above are from step 3.9. Step 3.10 changed only the command injection rule. Lab results stayed identical.

| Command injection, train+val | Before P3 | After 3.9 | After 3.10 |
|---|---|---|---|
| Recall, all | 0.257 | 0.277 | 0.764 |
| Recall, public payloads only | | 0.080 | 0.690 |
| False-positive rate | 0.031 | 0.000 | 0.000 |

- Tuned on train only. On validation alone, public recall went from 5 of 32 to 20 of 32 (62.5%, 95% interval 45% to 77%).
- Validation comes from the same public sources as train, and all benign samples are author-written.
- With text disguised as decimal HTML entities, 7 of 97 benign samples are flagged by any rule instead of 6.
- Sources: `eval/results/p3_cmdi.json`, `evasion_p3_cmdi.json`.
