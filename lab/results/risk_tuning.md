# Accumulated risk: choosing the settings (P5.3, P5.5)

Development campaigns, seeds 1 to 5, 4 streams and 3 speeds. **Event-level lab only**; the author wrote the attacks, the rules and the engine.

**Rule, fixed before the first run:** among settings with at most 1 false ticket per run on average, take the one that finds the most attacks. Ties go to fewer false tickets, then to the shorter memory. The simple count is tuned with the same rule.

Alerts alone find 80.4% of the attacks.

Each cell: attacks found by alerts or accumulated risk, and false tickets per run. The chosen setting is bold.

## Accumulated risk

| Ticket at | half-life 24 h | half-life 72 h | half-life 168 h | half-life 336 h |
|---:|---:|---:|---:|---:|
| 30 | 96.9%, 2.9 | 99.4%, 3.6 | 99.3%, 4.1 | 99.3%, 3.9 |
| 40 | 88.5%, 1.2 | 99.6%, 1.6 | 99.4%, 1.8 | 99.4%, 2.2 |
| 50 | 88.5%, 0.7 | 94.6%, 1.0 | 99.6%, 1.4 | 99.4%, 1.4 |
| 60 | 88.7%, 0.3 | 88.5%, 0.5 | 99.6%, 0.7 | 99.4%, 0.9 |
| 70 | 88.7%, 0.2 | 88.7%, 0.3 | 95.9%, 0.3 | **99.6%, 0.6** |
| 80 | 84.4%, 0.2 | 85.9%, 0.2 | 90.0%, 0.2 | 97.4%, 0.3 |
| 90 | 83.3%, 0.1 | 84.4%, 0.1 | 84.4%, 0.2 | 94.6%, 0.3 |
| 100 | 81.7%, 0.1 | 84.1%, 0.1 | 84.4%, 0.1 | 92.4%, 0.1 |
| 110 | 80.7%, 0.1 | 81.5%, 0.1 | 81.3%, 0.1 | 88.3%, 0.0 |
| 120 | 80.7%, 0.1 | 81.3%, 0.1 | 81.1%, 0.1 | 83.1%, 0.2 |

## Simple count of alerts and weak signals

| Ticket at | window 24 h | window 72 h | window 168 h | window 336 h | window 720 h |
|---:|---:|---:|---:|---:|---:|
| 2 | 85.9%, 7.7 | 96.7%, 9.0 | 96.7%, 9.1 | 95.2%, 9.2 | 93.3%, 9.8 |
| 3 | 88.3%, 3.0 | 88.1%, 4.0 | 99.3%, 4.7 | 99.1%, 4.3 | 97.8%, 4.4 |
| 4 | 87.4%, 1.0 | 87.6%, 1.3 | 94.6%, 1.9 | 96.9%, 1.9 | 98.0%, 2.0 |
| 5 | 85.6%, 0.4 | 85.7%, 0.5 | 85.7%, 0.7 | 93.9%, 1.0 | **95.0%, 0.9** |
| 6 | 85.7%, 0.1 | 85.7%, 0.1 | 85.7%, 0.2 | 93.9%, 0.7 | 94.4%, 0.4 |
| 7 | 85.7%, 0.0 | 85.7%, 0.0 | 85.7%, 0.2 | 90.6%, 0.3 | 93.9%, 0.3 |
| 8 | 85.7%, 0.0 | 85.7%, 0.0 | 85.7%, 0.1 | 85.6%, 0.2 | 93.9%, 0.3 |
| 9 | 82.6%, 0.0 | 83.9%, 0.0 | 84.3%, 0.0 | 84.4%, 0.2 | 93.1%, 0.2 |
| 10 | 81.5%, 0.0 | 81.9%, 0.0 | 82.4%, 0.0 | 82.2%, 0.1 | 90.6%, 0.2 |
| 11 | 81.5%, 0.0 | 81.5%, 0.0 | 82.2%, 0.0 | 82.2%, 0.1 | 90.0%, 0.2 |
| 12 | 80.6%, 0.0 | 80.6%, 0.0 | 80.7%, 0.0 | 81.3%, 0.1 | 87.6%, 0.2 |

## Quarantine limit

Always at least two alerting events. *Wrongful* means that the address is also used by a customer or an employee.

| Limit | Blocked per run | Wrongful per run, normal load | Wrongful per run, shared addresses | Wrongful per run, roaming customers | Wrongful per run, C7 | Single-address attackers with 2 or more alerts that are blocked |
|---:|---:|---:|---:|---:|---:|---:|
| 140 | 6.22 | 0.00 | 0.20 | 0.00 | 0.00 | 370/370 (100%) |
| 160 | 5.70 | 0.00 | 0.13 | 0.00 | 0.00 | 340/370 (92%) |
| 200 | 5.20 | 0.00 | 0.13 | 0.00 | 0.00 | 310/370 (84%) |
| 250 | 5.05 | 0.00 | 0.13 | 0.00 | 0.00 | 301/370 (81%) |
| 300 | 4.50 | 0.00 | 0.13 | 0.00 | 0.00 | 268/370 (72%) |

## Sensitivity (P5.5)

One weight changed by half at a time, with the chosen settings. *Rank agreement* is the Spearman correlation of the highest scores with the default (1 means the same order), among entities that reach the ticket limit by default. The others are ordinary customers whose order hardly changes and would hide any difference.

| Change | Rank agreement | Attacks found | False tickets per run | Wrongful quarantines per run |
|---|---:|---:|---:|---:|
| none | 1.000 | 99.6% | 0.55 | 0.05 |
| weak-signal points -50% | 0.963 | 80.9% | 0.00 | 0.05 |
| weak-signal points +50% | 0.989 | 99.4% | 1.87 | 0.05 |
| severity factor -50% | 0.993 | 99.6% | 0.55 | 0.03 |
| severity factor +50% | 0.988 | 99.6% | 0.53 | 0.05 |
| confidence factor -50% | 0.996 | 99.6% | 0.55 | 0.03 |
| confidence factor +50% | 0.998 | 99.6% | 0.55 | 0.05 |
| asset factor -50% | 0.997 | 99.6% | 0.55 | 0.05 |
| asset factor +50% | 0.998 | 99.6% | 0.55 | 0.05 |
| actor factor -50% | 1.000 | 99.6% | 0.55 | 0.05 |
| actor factor +50% | 0.999 | 99.6% | 0.55 | 0.05 |
| diversity -50% | 0.965 | 98.9% | 0.32 | 0.05 |
| diversity +50% | 0.996 | 99.6% | 0.53 | 0.05 |
| chain -50% | 1.000 | 99.6% | 0.55 | 0.05 |
| chain +50% | 1.000 | 99.6% | 0.55 | 0.05 |
| half-life -50% | 0.984 | 95.9% | 0.33 | 0.05 |
| half-life +50% | 0.999 | 99.6% | 0.50 | 0.05 |
| ticket -50% | 1.000 | 99.3% | 3.45 | 0.05 |
| ticket +50% | 1.000 | 90.6% | 0.05 | 0.05 |
| quarantine -50% | 1.000 | 99.6% | 0.55 | 0.05 |
| quarantine +50% | 1.000 | 99.6% | 0.55 | 0.03 |

Chosen: `{'half_life_hours': 336, 'ticket': 70, 'escalate': 140, 'quarantine': 140, 'count_window_hours': 720, 'count': 5}`. The quarantine limit is the lowest one, not below the escalation limit, without a wrongful block in every stream except *shared addresses*.
