# Attackers who adapt (P8.2)

- **Event-level lab only.** The author wrote these attacks, the rules and the engine. The attacker knows every limit exactly, which is the hardest case.
- The attacks were written after the rules and limits were frozen, and nothing was changed because of these results.
- A1 account takeover, A2 password spraying, A3 insider, A4 structuring and mules, A5 web attack. *Payloads* change A5 and hide the name of the scanner; *reversed order* changes A1 and A5. The other attacks of those streams are as before.
- The three speeds are the attacker's choice to slow down: 1, 24 and 720 times slower.
- An attack counts as found when at least one alert or ticket belongs to it. That does not mean that every step was seen.
- Seeds 21 to 30, used for nothing else. Simple count: 5 in 720 h. Code version `b458304316d2`.

## Attacks found

Mean share of the attacks in a run that are found, with a 95% t interval over runs. *Gain*: accumulated risk minus alerts alone, in points, paired by run.

| Stream | Speed | Alerts alone | + simple count | + accumulated risk | Gain |
|---|---|---|---|---|---|
| no adaptation | fast | 100.0% | 100.0% | 100.0% | +0.0 |
| no adaptation | normal | 100.0% | 100.0% | 100.0% | +0.0 |
| no adaptation | low-and-slow | 80.0% | 100.0% | 98.0% (93.5 to 100.0) | +18.0 (+13.5 to +22.5) |
| changing addresses | fast | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) | +0.0 |
| changing addresses | normal | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) | +0.0 |
| changing addresses | low-and-slow | 62.0% (57.5 to 66.5) | 84.0% (78.0 to 90.0) | 82.0% (77.5 to 86.5) | +20.0 (+20.0 to +20.0) |
| under the limits | fast | 62.0% (53.9 to 70.1) | 80.0% (73.3 to 86.7) | 86.0% (74.2 to 97.8) | +24.0 (+15.0 to +33.0) |
| under the limits | normal | 42.0% (33.9 to 50.1) | 56.0% (46.9 to 65.0) | 62.0% (49.5 to 74.5) | +20.0 (+8.3 to +31.7) |
| under the limits | low-and-slow | 20.0% | 52.0% (44.6 to 59.4) | 40.0% | +20.0 |
| encoded payloads | fast | 100.0% | 100.0% | 100.0% | +0.0 |
| encoded payloads | normal | 100.0% | 100.0% | 100.0% | +0.0 |
| encoded payloads | low-and-slow | 80.0% | 100.0% | 98.0% (93.5 to 100.0) | +18.0 (+13.5 to +22.5) |
| payloads that need evaluation | fast | 100.0% | 100.0% | 100.0% | +0.0 |
| payloads that need evaluation | normal | 100.0% | 100.0% | 100.0% | +0.0 |
| payloads that need evaluation | low-and-slow | 80.0% | 100.0% | 98.0% (93.5 to 100.0) | +18.0 (+13.5 to +22.5) |
| reversed order | fast | 100.0% | 100.0% | 100.0% | +0.0 |
| reversed order | normal | 100.0% | 100.0% | 100.0% | +0.0 |
| reversed order | low-and-slow | 80.0% | 100.0% | 98.0% (93.5 to 100.0) | +18.0 (+13.5 to +22.5) |
| everything at once | fast | 78.0% (73.5 to 82.5) | 78.0% (73.5 to 82.5) | 86.0% (76.3 to 95.7) | +8.0 (+0.6 to +15.4) |
| everything at once | normal | 54.0% (47.1 to 60.9) | 56.0% (50.0 to 62.0) | 60.0% (50.5 to 69.5) | +6.0 (-0.9 to +12.9) |
| everything at once | low-and-slow | 20.0% | 44.0% (38.0 to 50.0) | 40.0% | +20.0 |

## Per attack

Runs in which the attack was found, of 10: alerts alone, then with accumulated risk. In brackets the 95% Wilson interval of the second number.

| Stream | Speed | A1 | A2 | A3 | A4 | A5 |
|---|---|---|---|---|---|---|
| no adaptation | fast | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| no adaptation | normal | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| no adaptation | low-and-slow | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 0, 9 (60% to 98%) | 10, 10 (72% to 100%) |
| changing addresses | fast | 10, 10 (72% to 100%) | 8, 8 (49% to 94%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| changing addresses | normal | 10, 10 (72% to 100%) | 8, 8 (49% to 94%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| changing addresses | low-and-slow | 10, 10 (72% to 100%) | 1, 1 (2% to 40%) | 10, 10 (72% to 100%) | 0, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| under the limits | fast | 3, 10 (72% to 100%) | 8, 8 (49% to 94%) | 10, 10 (72% to 100%) | 0, 5 (24% to 76%) | 10, 10 (72% to 100%) |
| under the limits | normal | 4, 10 (72% to 100%) | 7, 7 (40% to 89%) | 0, 0 (0% to 28%) | 0, 4 (17% to 69%) | 10, 10 (72% to 100%) |
| under the limits | low-and-slow | 0, 10 (72% to 100%) | 0, 0 (0% to 28%) | 0, 0 (0% to 28%) | 0, 0 (0% to 28%) | 10, 10 (72% to 100%) |
| encoded payloads | fast | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| encoded payloads | normal | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| encoded payloads | low-and-slow | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 0, 9 (60% to 98%) | 10, 10 (72% to 100%) |
| payloads that need evaluation | fast | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| payloads that need evaluation | normal | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| payloads that need evaluation | low-and-slow | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 0, 9 (60% to 98%) | 10, 10 (72% to 100%) |
| reversed order | fast | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| reversed order | normal | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| reversed order | low-and-slow | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) | 0, 9 (60% to 98%) | 10, 10 (72% to 100%) |
| everything at once | fast | 10, 10 (72% to 100%) | 9, 9 (60% to 98%) | 10, 10 (72% to 100%) | 0, 4 (17% to 69%) | 10, 10 (72% to 100%) |
| everything at once | normal | 10, 10 (72% to 100%) | 7, 8 (49% to 94%) | 0, 0 (0% to 28%) | 0, 2 (6% to 51%) | 10, 10 (72% to 100%) |
| everything at once | low-and-slow | 0, 10 (72% to 100%) | 0, 0 (0% to 28%) | 0, 0 (0% to 28%) | 0, 0 (0% to 28%) | 10, 10 (72% to 100%) |

## Cost per run

| Stream | Speed | False alerts | False tickets, count | False tickets, accumulated risk | Addresses blocked | Of these wrongly |
|---|---|---:|---:|---:|---:|---:|
| no adaptation | fast | 23.0 | 0.4 | 0.0 | 9.6 | 0.0 |
| no adaptation | normal | 13.4 | 0.3 | 0.0 | 9.6 | 0.0 |
| no adaptation | low-and-slow | 2.0 | 0.4 | 0.0 | 5.8 | 0.0 |
| changing addresses | fast | 22.7 | 1.7 | 0.1 | 2.4 | 0.0 |
| changing addresses | normal | 13.2 | 1.8 | 0.1 | 1.4 | 0.0 |
| changing addresses | low-and-slow | 1.5 | 0.4 | 0.0 | 1.4 | 0.0 |
| under the limits | fast | 16.3 | 1.3 | 0.1 | 1.1 | 0.0 |
| under the limits | normal | 0.5 | 2.0 | 0.1 | 1.1 | 0.0 |
| under the limits | low-and-slow | 0.0 | 0.3 | 0.0 | 1.0 | 0.0 |
| encoded payloads | fast | 23.0 | 0.4 | 0.0 | 9.6 | 0.0 |
| encoded payloads | normal | 13.4 | 0.3 | 0.0 | 9.6 | 0.0 |
| encoded payloads | low-and-slow | 2.0 | 0.4 | 0.0 | 5.8 | 0.0 |
| payloads that need evaluation | fast | 23.0 | 0.4 | 0.0 | 9.6 | 0.0 |
| payloads that need evaluation | normal | 13.4 | 0.3 | 0.0 | 9.6 | 0.0 |
| payloads that need evaluation | low-and-slow | 2.0 | 0.4 | 0.0 | 5.8 | 0.0 |
| reversed order | fast | 23.0 | 0.4 | 0.0 | 9.6 | 0.0 |
| reversed order | normal | 13.4 | 0.3 | 0.0 | 9.6 | 0.0 |
| reversed order | low-and-slow | 2.0 | 0.4 | 0.0 | 5.8 | 0.0 |
| everything at once | fast | 13.3 | 1.8 | 0.3 | 0.0 | 0.0 |
| everything at once | normal | 0.5 | 1.7 | 0.0 | 0.0 | 0.0 |
| everything at once | low-and-slow | 0.0 | 0.5 | 0.0 | 0.0 | 0.0 |

## Grouping

BCubed F1 of the alerts, and what the best incident of an attack holds. *Minus*: full engine minus the simpler method, F1 in points, paired by run. None of the intervals is corrected for the number of comparisons.

| Stream | Speed | Alerts | Incidents | F1, same source IP | F1, full engine | Minus same source IP | Minus engine without tactic order | Alerts in the best incident |
|---|---|---:|---:|---|---|---|---|---:|
| no adaptation | fast | 157.5 | 11.2 | 72.5% (72.0 to 72.9) | 74.2% (68.9 to 79.4) | +1.7 (-3.5 to +6.9) | +0.0 | 82% |
| no adaptation | normal | 124.5 | 10.5 | 73.4% (72.9 to 73.9) | 75.7% (71.2 to 80.2) | +2.3 (-1.9 to +6.5) | +0.0 | 82% |
| no adaptation | low-and-slow | 65.8 | 7.5 | 90.3% (88.6 to 92.0) | 89.2% (87.0 to 91.4) | -1.1 (-2.2 to -0.1) | +0.0 | 86% |
| changing addresses | fast | 104.2 | 20.4 | 44.7% (41.5 to 47.9) | 69.1% (65.3 to 72.9) | +24.4 (+17.9 to +30.8) | +0.0 | 70% |
| changing addresses | normal | 86.0 | 19.9 | 40.0% (37.2 to 42.8) | 71.7% (69.6 to 73.7) | +31.6 (+28.1 to +35.2) | +0.0 | 71% |
| changing addresses | low-and-slow | 58.4 | 18.1 | 20.9% (18.4 to 23.5) | 79.8% (78.3 to 81.3) | +58.9 (+55.3 to +62.4) | +0.0 | 65% |
| under the limits | fast | 39.7 | 5.0 | 79.1% (74.8 to 83.4) | 63.7% (57.5 to 69.9) | -15.4 (-17.7 to -13.1) | +0.0 | 89% |
| under the limits | normal | 11.2 | 3.1 | 97.7% (95.3 to 100.0) | 97.7% (95.3 to 100.0) | +0.0 | +0.0 | 90% |
| under the limits | low-and-slow | 9.0 | 1.0 | 100.0% | 100.0% | +0.0 | +0.0 | 100% |
| encoded payloads | fast | 148.5 | 11.2 | 70.6% (70.2 to 71.0) | 72.7% (67.2 to 78.2) | +2.1 (-3.4 to +7.6) | +0.0 | 82% |
| encoded payloads | normal | 115.5 | 10.5 | 71.0% (70.6 to 71.4) | 74.0% (69.2 to 78.7) | +3.0 (-1.5 to +7.4) | +0.0 | 82% |
| encoded payloads | low-and-slow | 56.8 | 7.5 | 88.7% (86.8 to 90.6) | 87.4% (85.0 to 89.9) | -1.2 (-2.5 to -0.0) | +0.0 | 86% |
| payloads that need evaluation | fast | 142.5 | 11.2 | 69.2% (68.8 to 69.6) | 71.5% (65.8 to 77.2) | +2.3 (-3.5 to +8.1) | +0.0 | 82% |
| payloads that need evaluation | normal | 109.5 | 10.5 | 69.2% (68.7 to 69.6) | 72.5% (67.5 to 77.5) | +3.3 (-1.4 to +8.1) | +0.0 | 82% |
| payloads that need evaluation | low-and-slow | 50.8 | 7.5 | 87.2% (85.1 to 89.3) | 85.9% (83.2 to 88.6) | -1.3 (-2.7 to +0.1) | +0.0 | 86% |
| reversed order | fast | 157.5 | 14.0 | 72.5% (72.0 to 72.9) | 69.3% (64.1 to 74.5) | -3.1 (-8.2 to +2.0) | -4.8 (-5.4 to -4.2) | 68% |
| reversed order | normal | 124.5 | 13.3 | 73.4% (72.9 to 73.9) | 70.8% (66.2 to 75.3) | -2.6 (-6.9 to +1.7) | -5.0 (-5.6 to -4.3) | 66% |
| reversed order | low-and-slow | 65.8 | 10.5 | 90.3% (88.6 to 92.0) | 79.5% (77.7 to 81.2) | -10.9 (-11.9 to -9.8) | -9.7 (-10.3 to -9.2) | 66% |
| everything at once | fast | 37.4 | 5.9 | 55.7% (53.8 to 57.6) | 62.2% (54.9 to 69.5) | +6.5 (-2.2 to +15.1) | +0.0 | 79% |
| everything at once | normal | 13.0 | 4.3 | 40.3% (37.6 to 43.0) | 83.1% (80.1 to 86.2) | +42.8 (+38.4 to +47.2) | +0.0 | 72% |
| everything at once | low-and-slow | 3.0 | 3.0 | 50.0% | 50.0% | +0.0 | +0.0 | 33% |
