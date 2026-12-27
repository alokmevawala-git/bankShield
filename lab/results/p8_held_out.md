# Held-out campaigns (P8.6)

- **Event-level lab only**, and a weak hold-out: the author wrote C2 (web attack) and C4 (structuring) and had seen how the first rules did on them. No rule, window or limit was chosen on them.
- Run once, after everything was frozen. The settings were not changed afterwards.
- An attack counts as found when at least one alert or ticket belongs to it.
- Seeds 21 to 30, used for nothing else. Simple count: 5 in 720 h. Code version `b458304316d2`.

## Attacks found

Mean share of the attacks in a run that are found, with a 95% t interval over runs. *Gain*: accumulated risk minus alerts alone, in points, paired by run.

| Stream | Speed | Alerts alone | + simple count | + accumulated risk | Gain |
|---|---|---|---|---|---|
| held-out | fast | 100.0% | 100.0% | 100.0% | +0.0 |
| held-out | normal | 100.0% | 100.0% | 100.0% | +0.0 |
| held-out | low-and-slow | 50.0% | 100.0% | 100.0% | +50.0 |

## Per attack

Runs in which the attack was found, of 10: alerts alone, then with accumulated risk. In brackets the 95% Wilson interval of the second number.

| Stream | Speed | C2 | C4 |
|---|---|---|---|
| held-out | fast | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| held-out | normal | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| held-out | low-and-slow | 10, 10 (72% to 100%) | 0, 10 (72% to 100%) |

## Cost per run

| Stream | Speed | False alerts | False tickets, count | False tickets, accumulated risk | Addresses blocked | Of these wrongly |
|---|---|---:|---:|---:|---:|---:|
| held-out | fast | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 |
| held-out | normal | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 |
| held-out | low-and-slow | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 |

## Grouping

BCubed F1 of the alerts, and what the best incident of an attack holds. *Minus*: full engine minus the simpler method, F1 in points, paired by run. None of the intervals is corrected for the number of comparisons.

| Stream | Speed | Alerts | Incidents | F1, same source IP | F1, full engine | Minus same source IP | Minus engine without tactic order | Alerts in the best incident |
|---|---|---:|---:|---|---|---|---|---:|
| held-out | fast | 38.0 | 2.0 | 80.2% (79.5 to 80.9) | 100.0% | +19.8 (+19.1 to +20.5) | +0.0 | 100% |
| held-out | normal | 38.0 | 2.0 | 80.2% (79.5 to 80.9) | 100.0% | +19.8 (+19.1 to +20.5) | +0.0 | 100% |
| held-out | low-and-slow | 18.0 | 1.0 | 100.0% | 100.0% | +0.0 | +0.0 | 100% |
