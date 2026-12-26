# Accumulated risk against alerts alone (P5.4, P5.6, RQ2)

Development campaigns, seeds 11 to 20, which were not used to choose the settings. Mean over seeds with a 95% t interval.

- **Event-level lab only.** The author wrote the campaigns, the rules, the weak signals and the engine. The campaigns are the ones the settings were chosen on; only the seeds are new.
- C2 and C4 are held out and were not run (P8.6).
- *Alerts alone* is the system before P5. Every alert in the lab already scores 60 or more, so it opens a ticket by itself. The other methods come on top of the alerts.
- An attack counts as found when an alert fires on one of its events, or when a ticket opens to which the attack supplied most of the points. A ticket from mostly benign points is false.
- *Shared addresses*: customers, staff and most attackers sit behind 3 addresses. *Roaming customers*: 3 in 10 customers sometimes use one of 10 mobile addresses.

## Attacks found

| Stream | Speed | Alerts alone | + simple count (5 in 720 h) | + accumulated risk | Accumulated risk minus alerts, points | Accumulated risk minus count, points |
|---|---|---|---|---|---|---|
| normal load | fast | 88.9% | 88.9% | 88.9% | +0.0 | +0.0 |
| normal load | normal | 73.3% (69.2 to 77.4) | 85.6% (81.7 to 89.4) | 88.9% | +15.6 (+11.5 to +19.7) | +3.3 (-0.5 to +7.2) |
| normal load | low-and-slow | 66.7% | 81.1% (77.3 to 85.0) | 85.6% (81.7 to 89.4) | +18.9 (+15.0 to +22.7) | +4.4 (+0.3 to +8.5) |
| shared addresses | fast | 77.8% | 77.8% | 84.4% (80.3 to 88.5) | +6.7 (+2.6 to +10.8) | +6.7 (+2.6 to +10.8) |
| shared addresses | normal | 66.7% | 77.8% | 85.6% (81.7 to 89.4) | +18.9 (+15.0 to +22.7) | +7.8 (+3.9 to +11.6) |
| shared addresses | low-and-slow | 66.7% | 78.9% (76.4 to 81.4) | 82.2% (78.1 to 86.3) | +15.6 (+11.5 to +19.7) | +3.3 (-0.5 to +7.2) |
| roaming customers | fast | 88.9% | 88.9% | 88.9% | +0.0 | +0.0 |
| roaming customers | normal | 73.3% (69.2 to 77.4) | 84.4% (80.3 to 88.5) | 87.8% (85.3 to 90.3) | +14.4 (+10.6 to +18.3) | +3.3 (-0.5 to +7.2) |
| roaming customers | low-and-slow | 66.7% | 80.0% (76.6 to 83.4) | 86.7% (83.3 to 90.0) | +20.0 (+16.6 to +23.4) | +6.7 (+2.6 to +10.8) |
| C7 | fast | 100.0% | 100.0% | 100.0% | +0.0 | +0.0 |
| C7 | normal | 100.0% | 100.0% | 100.0% | +0.0 | +0.0 |
| C7 | low-and-slow | 0.0% | 100.0% | 100.0% | +100.0 | +0.0 |

## Which attacks, normal load and C7

Runs in which the attack was found, of 10. *Only by*: missed by the alerts. Delay: hours of simulated time from the start of the attack to the ticket.

| Campaign | Speed | Alerts alone | Only by the count | Only by accumulated risk | Mean delay, accumulated risk |
|---|---|---:|---:|---:|---:|
| C1 | fast | 10 | 0 | 0 |  |
| C1 | normal | 10 | 0 | 0 |  |
| C1 | low-and-slow | 10 | 0 | 0 |  |
| C3 | fast | 10 | 0 | 0 |  |
| C3 | normal | 10 | 0 | 0 |  |
| C3 | low-and-slow | 10 | 0 | 0 |  |
| C5 | fast | 10 | 0 | 0 |  |
| C5 | normal | 6 | 1 | 4 | 10.4 h |
| C5 | low-and-slow | 0 | 3 | 7 | 330.4 h |
| C6 | fast | 10 | 0 | 0 |  |
| C6 | normal | 10 | 0 | 0 |  |
| C6 | low-and-slow | 10 | 0 | 0 |  |
| S1 | fast | 10 | 0 | 0 |  |
| S1 | normal | 0 | 10 | 10 | 0.2 h |
| S1 | low-and-slow | 0 | 10 | 10 | 6.6 h |
| S2 | fast | 10 | 0 | 0 |  |
| S2 | normal | 10 | 0 | 0 |  |
| S2 | low-and-slow | 10 | 0 | 0 |  |
| S3 | fast | 0 | 0 | 0 |  |
| S3 | normal | 0 | 0 | 0 |  |
| S3 | low-and-slow | 0 | 0 | 0 |  |
| S4 | fast | 10 | 0 | 0 |  |
| S4 | normal | 10 | 0 | 0 |  |
| S4 | low-and-slow | 10 | 0 | 0 |  |
| S5 | fast | 10 | 0 | 0 |  |
| S5 | normal | 10 | 0 | 0 |  |
| S5 | low-and-slow | 10 | 0 | 0 |  |
| C7 | fast | 10 | 0 | 0 |  |
| C7 | normal | 10 | 0 | 0 |  |
| C7 | low-and-slow | 0 | 10 | 10 | 225.2 h |

## What it costs

Per run. *False tickets* come on top of the false alerts. *Benign entities over the limit* also counts those that false alerts pushed there. *Wrongful*: a blocked address that a customer or employee also uses.

| Stream | Speed | False alerts | Tickets opened by accumulated risk | False tickets, count | False tickets, accumulated risk | Benign entities over the limit | Quarantines | Wrongful |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| normal load | fast | 17.7 | 0.0 | 0.2 | 0.0 | 0.9 | 11.8 | 0.0 |
| normal load | normal | 10.6 | 2.9 | 0.3 | 0.0 | 0.4 | 10.8 | 0.0 |
| normal load | low-and-slow | 3.0 | 6.6 | 0.8 | 0.0 | 0.2 | 5.8 | 0.0 |
| shared addresses | fast | 17.5 | 0.6 | 0.2 | 0.0 | 0.8 | 8.5 | 0.7 |
| shared addresses | normal | 10.0 | 2.8 | 0.2 | 0.0 | 0.3 | 8.3 | 0.5 |
| shared addresses | low-and-slow | 3.0 | 8.9 | 2.5 | 2.3 | 1.8 | 3.3 | 0.5 |
| roaming customers | fast | 17.7 | 1.7 | 1.4 | 1.6 | 2.5 | 11.8 | 0.0 |
| roaming customers | normal | 10.6 | 4.6 | 1.1 | 1.8 | 2.2 | 10.8 | 0.0 |
| roaming customers | low-and-slow | 3.0 | 7.5 | 2.3 | 0.9 | 1.0 | 5.8 | 0.0 |
| C7 | fast | 4.0 | 0.1 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 |
| C7 | normal | 4.0 | 0.1 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 |
| C7 | low-and-slow | 0.0 | 2.4 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Ablation: one part removed, same limits

Mean over all streams and speeds. *Lost*: attacks found by the full score minus this method, in points, paired by seed with a 95% t interval.

| Method | Attacks found | Lost against the full score | Low-and-slow only | False tickets per run | Quarantines per run | Wrongful per run |
|---|---:|---|---:|---:|---:|---:|
| alerts alone | 72.4% | +17.5 (+16.0 to +19.0) | 50.0% | 0.00 | | |
| accumulated risk | 89.9% |  | 88.6% | 0.55 | 6.41 | 0.14 |
| simple count (5 in 720 h) | 86.9% | +3.0 (+1.6 to +4.3) | 85.0% | 0.83 |  |  |
| without weak signals | 72.4% | +17.5 (+16.0 to +19.0) | 50.0% | 0.00 | 6.41 | 0.14 |
| without fading | 90.5% | -0.6 (-1.3 to +0.2) | 90.3% | 0.70 | 6.41 | 0.14 |
| without tactic diversity | 86.9% | +3.1 (+1.7 to +4.4) | 84.4% | 0.35 | 6.41 | 0.14 |
| without chain context | 89.9% | +0.0 | 88.6% | 0.55 | 6.41 | 0.14 |
| without severity | 89.9% | +0.0 | 88.6% | 0.58 | 5.13 | 0.09 |
| without confidence | 89.9% | +0.0 | 88.6% | 0.55 | 5.37 | 0.10 |
| without asset | 89.9% | +0.0 | 88.6% | 0.55 | 6.41 | 0.14 |
| without actor | 89.9% | +0.0 | 88.6% | 0.55 | 6.41 | 0.14 |
