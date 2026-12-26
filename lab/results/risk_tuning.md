# Accumulated risk: choosing the settings (P5.3, P5.5)

Development campaigns, seeds 1 to 5, 4 streams and 3 speeds. **Event-level lab only**; the author wrote the attacks, the rules and the engine.

**Rule, fixed before the first run:** among settings with at most 1 false ticket per run on average, take the one that finds the most attacks. Ties go to fewer false tickets, then to the shorter memory. The simple count is tuned with the same rule.

Alerts alone find 72.0% of the attacks.

Each cell: attacks found by alerts or accumulated risk, and false tickets per run. The chosen setting is bold.

## Accumulated risk

| Ticket at | half-life 24 h | half-life 72 h | half-life 168 h | half-life 336 h |
|---:|---:|---:|---:|---:|
| 30 | 95.9%, 2.9 | 98.5%, 3.6 | 98.1%, 4.2 | 98.1%, 3.9 |
| 40 | 80.6%, 1.2 | 91.7%, 1.6 | 91.5%, 1.8 | 91.5%, 2.2 |
| 50 | 80.4%, 0.7 | 86.5%, 1.0 | 91.7%, 1.4 | 91.5%, 1.4 |
| 60 | 80.4%, 0.3 | 80.4%, 0.5 | 91.5%, 0.7 | 91.3%, 0.9 |
| 70 | 80.4%, 0.2 | 80.6%, 0.2 | 87.6%, 0.4 | **91.5%, 0.6** |
| 80 | 76.1%, 0.2 | 77.6%, 0.1 | 81.7%, 0.3 | 89.3%, 0.3 |
| 90 | 75.0%, 0.1 | 76.1%, 0.1 | 76.1%, 0.2 | 86.5%, 0.3 |
| 100 | 73.3%, 0.1 | 75.7%, 0.1 | 76.1%, 0.1 | 84.3%, 0.1 |
| 110 | 72.4%, 0.1 | 73.1%, 0.1 | 73.0%, 0.2 | 80.2%, 0.1 |
| 120 | 72.4%, 0.1 | 73.0%, 0.1 | 72.8%, 0.2 | 75.0%, 0.2 |

## Simple count of alerts and weak signals

| Ticket at | window 24 h | window 72 h | window 168 h | window 336 h | window 720 h |
|---:|---:|---:|---:|---:|---:|
| 2 | 78.1%, 7.7 | 88.5%, 9.0 | 88.3%, 9.1 | 86.9%, 9.2 | 85.0%, 9.8 |
| 3 | 80.0%, 3.0 | 79.8%, 4.0 | 90.9%, 4.7 | 90.7%, 4.3 | 89.4%, 4.4 |
| 4 | 79.1%, 1.0 | 79.3%, 1.3 | 86.3%, 2.0 | 88.5%, 1.9 | 89.6%, 2.0 |
| 5 | 77.2%, 0.4 | 77.4%, 0.5 | 77.4%, 0.7 | 85.6%, 1.0 | **86.7%, 0.9** |
| 6 | 77.4%, 0.1 | 77.4%, 0.1 | 77.4%, 0.2 | 85.6%, 0.7 | 86.1%, 0.4 |
| 7 | 77.4%, 0.0 | 77.4%, 0.0 | 77.4%, 0.2 | 82.2%, 0.3 | 85.6%, 0.3 |
| 8 | 77.4%, 0.0 | 77.4%, 0.0 | 77.4%, 0.1 | 77.2%, 0.2 | 85.6%, 0.3 |
| 9 | 74.3%, 0.0 | 75.6%, 0.0 | 75.9%, 0.0 | 76.1%, 0.2 | 84.8%, 0.2 |
| 10 | 73.1%, 0.0 | 73.5%, 0.0 | 74.1%, 0.0 | 73.9%, 0.1 | 82.2%, 0.2 |
| 11 | 73.1%, 0.0 | 73.1%, 0.0 | 73.9%, 0.0 | 73.9%, 0.1 | 81.7%, 0.2 |
| 12 | 72.2%, 0.0 | 72.2%, 0.0 | 72.4%, 0.0 | 73.0%, 0.1 | 79.3%, 0.2 |

## Quarantine limit

Always at least two alerting events. *Wrongful* means that the address is also used by a customer or an employee.

| Limit | Blocked per run | Wrongful per run, normal load | Wrongful per run, shared addresses | Wrongful per run, roaming customers | Wrongful per run, C7 | Single-address attackers with 2 or more alerts that are blocked |
|---:|---:|---:|---:|---:|---:|---:|
| 140 | 6.32 | 0.00 | 0.60 | 0.00 | 0.00 | 370/370 (100%) |
| 160 | 5.82 | 0.00 | 0.60 | 0.00 | 0.00 | 340/370 (92%) |
| 200 | 5.30 | 0.00 | 0.53 | 0.00 | 0.00 | 310/370 (84%) |
| 250 | 5.10 | 0.00 | 0.33 | 0.00 | 0.00 | 301/370 (81%) |
| 300 | 4.53 | 0.00 | 0.27 | 0.00 | 0.00 | 268/370 (72%) |

## Sensitivity (P5.5)

One weight changed by half at a time, with the chosen settings. *Rank agreement* is the Spearman correlation of the highest scores with the default (1 means the same order), among entities that reach the ticket limit by default. The others are ordinary customers whose order hardly changes and would hide any difference.

| Change | Rank agreement | Attacks found | False tickets per run | Wrongful quarantines per run |
|---|---:|---:|---:|---:|
| none | 1.000 | 91.5% | 0.57 | 0.15 |
| weak-signal points -50% | 0.965 | 72.8% | 0.03 | 0.15 |
| weak-signal points +50% | 0.993 | 91.5% | 1.90 | 0.15 |
| severity factor -50% | 0.996 | 91.5% | 0.57 | 0.15 |
| severity factor +50% | 0.990 | 91.5% | 0.57 | 0.15 |
| confidence factor -50% | 0.997 | 91.5% | 0.57 | 0.15 |
| confidence factor +50% | 0.998 | 91.5% | 0.57 | 0.15 |
| asset factor -50% | 0.999 | 91.5% | 0.57 | 0.15 |
| asset factor +50% | 0.998 | 91.5% | 0.57 | 0.15 |
| actor factor -50% | 0.999 | 91.5% | 0.57 | 0.15 |
| actor factor +50% | 0.999 | 91.5% | 0.57 | 0.15 |
| diversity -50% | 0.966 | 90.6% | 0.33 | 0.15 |
| diversity +50% | 0.995 | 91.5% | 0.55 | 0.15 |
| chain -50% | 1.000 | 91.5% | 0.57 | 0.15 |
| chain +50% | 1.000 | 91.5% | 0.57 | 0.15 |
| half-life -50% | 0.985 | 87.6% | 0.38 | 0.15 |
| half-life +50% | 0.999 | 91.5% | 0.52 | 0.15 |
| ticket -50% | 1.000 | 91.3% | 3.45 | 0.15 |
| ticket +50% | 1.000 | 82.4% | 0.07 | 0.15 |
| quarantine -50% | 1.000 | 91.5% | 0.57 | 0.15 |
| quarantine +50% | 1.000 | 91.5% | 0.57 | 0.10 |

Chosen: `{'half_life_hours': 336, 'ticket': 70, 'escalate': 140, 'quarantine': 140, 'count_window_hours': 720, 'count': 5}`. The quarantine limit is the lowest one, not below the escalation limit, without a wrongful block in every stream except *shared addresses*.
