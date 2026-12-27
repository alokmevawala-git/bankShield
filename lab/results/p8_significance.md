# Significance tests (P8.3)

Exact two-sided sign-flip test, paired by seed (10 seeds, so the smallest possible p is 0.0020). Differences in points with a 95% t interval.

- **Event-level lab only.** The author wrote the attacks, the rules and the engine. The seeds change times, addresses, victims and ordinary traffic; the attacks stay the same. A small p therefore says that the difference is not chance *in this generator*. It says nothing about other attacks or a real bank.
- The development campaigns are the ones the settings were chosen on; only the seeds are new.
- The tests were planned after the intervals of P4 and P5 had been seen, so they confirm those results and are not independent of them.
- *p, corrected*: Holm, over the three main tests, and in each detailed table over its rows.

## Main tests

One value per seed: the mean over all streams and speeds, each counting the same.

| Question | Mean difference | p | p, corrected | Clear at 5%? |
|---|---|---:|---:|---|
| RQ1: full engine minus grouping by source IP, BCubed F1 | -0.2 (-2.4 to +2.0) | 0.834 | 0.834 | no |
| RQ2: accumulated risk minus alerts alone, attacks found | +17.5 (+16.0 to +19.0) | 0.002 | 0.006 | yes |
| RQ2: accumulated risk minus the simple count, attacks found | +3.0 (+1.6 to +4.3) | 0.004 | 0.008 | yes |

## RQ1: full engine minus grouping by source IP, BCubed F1

| Stream | Speed | Mean difference | p | p, corrected | Clear at 5%? |
|---|---|---|---:|---:|---|
| crowded | fast | +1.6 (-0.3 to +3.5) | 0.092 | 0.551 | no |
| crowded | normal | +5.5 (+3.3 to +7.7) | 0.002 | 0.021 | yes, better |
| crowded | low-and-slow | +1.2 (-3.3 to +5.7) | 0.574 | 1.000 | no |
| normal load | fast | -1.3 (-4.5 to +1.9) | 0.395 | 1.000 | no |
| normal load | normal | +1.0 (-3.9 to +5.9) | 0.768 | 1.000 | no |
| normal load | low-and-slow | -2.6 (-4.5 to -0.7) | 0.021 | 0.172 | no |
| shared addresses | fast | +3.6 (-0.3 to +7.4) | 0.070 | 0.492 | no |
| shared addresses | normal | +3.2 (-1.7 to +8.0) | 0.170 | 0.850 | no |
| shared addresses | low-and-slow | -1.8 (-4.6 to +1.1) | 0.188 | 0.850 | no |
| C7 | fast | -6.4 (-9.4 to -3.5) | 0.004 | 0.039 | yes, worse |
| C7 | normal | -6.4 (-9.4 to -3.5) | 0.004 | 0.039 | yes, worse |

## RQ2: accumulated risk minus alerts alone, attacks found

| Stream | Speed | Mean difference | p | p, corrected | Clear at 5%? |
|---|---|---|---:|---:|---|
| normal load | fast | +0.0 | 1.000 | 1.000 | no |
| normal load | normal | +15.6 (+11.5 to +19.7) | 0.002 | 0.023 | yes, better |
| normal load | low-and-slow | +18.9 (+15.0 to +22.7) | 0.002 | 0.023 | yes, better |
| shared addresses | fast | +6.7 (+2.6 to +10.8) | 0.031 | 0.156 | no |
| shared addresses | normal | +18.9 (+15.0 to +22.7) | 0.002 | 0.023 | yes, better |
| shared addresses | low-and-slow | +15.6 (+11.5 to +19.7) | 0.002 | 0.023 | yes, better |
| roaming customers | fast | +0.0 | 1.000 | 1.000 | no |
| roaming customers | normal | +14.4 (+10.6 to +18.3) | 0.002 | 0.023 | yes, better |
| roaming customers | low-and-slow | +20.0 (+16.6 to +23.4) | 0.002 | 0.023 | yes, better |
| C7 | fast | +0.0 | 1.000 | 1.000 | no |
| C7 | normal | +0.0 | 1.000 | 1.000 | no |
| C7 | low-and-slow | +100.0 | 0.002 | 0.023 | yes, better |

## RQ2: accumulated risk minus the simple count, attacks found

| Stream | Speed | Mean difference | p | p, corrected | Clear at 5%? |
|---|---|---|---:|---:|---|
| normal load | fast | +0.0 | 1.000 | 1.000 | no |
| normal load | normal | +3.3 (-0.5 to +7.2) | 0.250 | 1.000 | no |
| normal load | low-and-slow | +4.4 (+0.3 to +8.5) | 0.125 | 1.000 | no |
| shared addresses | fast | +6.7 (+2.6 to +10.8) | 0.031 | 0.344 | no |
| shared addresses | normal | +7.8 (+3.9 to +11.6) | 0.016 | 0.188 | no |
| shared addresses | low-and-slow | +3.3 (-0.5 to +7.2) | 0.250 | 1.000 | no |
| roaming customers | fast | +0.0 | 1.000 | 1.000 | no |
| roaming customers | normal | +3.3 (-0.5 to +7.2) | 0.250 | 1.000 | no |
| roaming customers | low-and-slow | +6.7 (+2.6 to +10.8) | 0.031 | 0.344 | no |
| C7 | fast | +0.0 | 1.000 | 1.000 | no |
| C7 | normal | +0.0 | 1.000 | 1.000 | no |
| C7 | low-and-slow | +0.0 | 1.000 | 1.000 | no |
