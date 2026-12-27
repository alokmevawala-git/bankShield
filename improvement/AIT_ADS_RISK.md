# Which alerts first? Our risk score against a published method, on attacks by other people (2026-12-28)

**Question:** an analyst has little time. Does the accumulated risk put the alerts of a real attack at the top of the list, better than a published method?

The first part (method, development, plan) was written and committed **before** the final run on six scenarios. **Result: 98.9% against 89.0%, but not statistically significant (p 0.094).** See "Final result".

## Data
AIT-ADS, as in [AIT_ADS_FIT.md](AIT_ADS_FIT.md): eight runs of one attack plan on a simulated company network. `russellmitchell` and `shaw` for development, `fox`, `harrison`, `santos`, `wardbeck`, `wheeler`, `wilson` for the final run.

- Alerts of Wazuh and Suricata, as in the paper. AMiner is left out: its alerts have no level.
- Wazuh stores each Suricata alert a second time, from the file `fast.log`. These copies are left out, as in the paper. (The grouping test of the same day still contained them.)
- The same rule, machine, address and user again within 60 seconds counts as one alert.
- Alerts that may belong to the attack but have no label are not scored.

## The published method
Uetz et al., "Can Risk-Based Alerting Mitigate Cybersecurity Alert Fatigue?", [arXiv 2609.02465](https://arxiv.org/abs/2609.02465). The score of an alert is a weighted mean of five parts:

| Part | An alert is more suspicious if | Weight |
|---|---|---:|
| Rule level | its rule is serious | 12% |
| Accumulation | many alerts come from the same machine within 1 minute | 24% |
| Variety | many **different** rules fire on the machine within 1 hour | 44% |
| Rarity | its rule fires rarely within 1 day | 10% |
| Aperiodicity | its rule fires at irregular times | 10% |

Machine means the source address for Suricata, as in the paper. We wrote it anew from the formulas in the paper and in the authors' repository, which has no licence; nothing was copied.

**Is our copy right?** On `russellmitchell`, with every alert as it is, AUROC:

| Part | Wazuh, paper | Wazuh, ours | Suricata, paper | Suricata, ours |
|---|---:|---:|---:|---:|
| Rule level | 0.99 | 0.99 | 0.81 | 0.81 |
| Accumulation | 1.00 | 1.00 | 0.66 | 0.66 |
| Variety | 1.00 | 1.00 | 0.96 | 0.96 |
| Rarity | 0.07 | 0.07 | 0.99 | 0.99 |

The numbers of alerts are the same too (23,116 and 9,186).

**Two differences from the paper**
1. *Aperiodicity is left out*, the other four weights grow in proportion. It needs a Fourier transform over a whole day for every alert.
2. *Past only.* The paper looks half a window ahead, up to 12 hours for rarity. Our score decides when the alert arrives, so the fair rival also uses the past only. The paper reports that this costs it 17% on average. The version that looks ahead is shown as well.

Even with the past only, the published method knows how many alerts the whole recording has. That is a small advantage for it, and we leave it.

## What was added to our score
With `CORRELATION_MACHINES` on (off by default; bank results do not change):
1. The **machine** collects risk, like users, addresses and accounts.
2. **Routine alerts add nothing:** a rule that already fired 5 times on the machine within 24 hours. This rule and its number come from the grouping and were not chosen again.
3. The **same rule again** on a machine renews its points instead of adding to them. One fault can raise the same alert all day; only different rules add up.

Half-life (14 days), points and the bonus for different tactics are those of the bank.

**Score of an alert:** the highest score among the entities it counts for, right after it came in. A routine alert has only its own points. Severity: Wazuh level 0 to 6 low, 7 to 11 medium, 12 to 14 high, 15 critical; Suricata priority 1 high, 2 medium, 3 low.

## Development on `russellmitchell` and `shaw`
Mean of the two, our score in the real engine:

| Method | AUROC | Attack in the top 10% | Attack in the top 1% |
|---|---:|---:|---:|
| Rule level only | 61.9% | 52% | 33% |
| Number of alerts on the machine in 1 h | 11.5% | 0% | 0% |
| Published, past only | 93.4% | 85% | 70% |
| Published, looks up to 12 h ahead | 99.6% | 100% | 78% |
| Published without rarity, past only | 85.0% | 70% | 62% |
| Rarity only, past only | 99.0% | 98% | 78% |
| Routine alerts last, then rule level | 98.8% | 100% | 44% |
| Ours as it was | 54.3% | 1% | 0% |
| **Ours with machines** | **99.8%** | **100%** | **98%** |

40 settings were compared with a fast copy (half-life 0.5 to 336 h, routine from 3 to 20 or never, repeats adding up or not).
- Without the routine rule and with repeats adding up, the score is **far worse than guessing** (6 to 13%): the machine with the most ordinary alerts wins. The score of the bank cannot be used on such a network as it is.
- With the routine rule, half-lives from 2 to 336 hours are equal, so the bank's value stays.
- Routine from 3 alerts would be slightly better at the top of the list. Kept at 5, because the grouping uses it.
- **Most of the gain comes from setting routine alerts apart**, not from adding up risk. So that rule on its own is one of the methods below.

## Frozen plan for the one final run
| | |
|---|---|
| Measure | **AUROC**: the chance that an attack alert has a higher score than an ordinary one. 50% is guessing. Each attack step counts the same. Also: how much of the attack is in the top 10% and top 1% of the list, and AUROC with every alert counting the same |
| **Main test** | Ours with machines against the published method with the past only. One difference per attack, exact two-sided sign-flip test over six pairs; the smallest possible p is 0.031. Only this one test |
| Shown beside it, without a test | The published method looking ahead, and without rarity; rarity alone; rule level; number of alerts in 1 hour; routine alerts last and then rule level; our score as it was |
| Expected | Better than the published method with the past only by about 3 to 8 points. About equal to the version that looks ahead, to rarity alone and to "routine alerts last" |
| Afterwards | Nothing is tuned and nothing is run again. If ours loses, that is the result |

**Limits known before**
- Six runs of **one attack plan** in one kind of simulated network, not six independent proofs. Not a bank.
- The six scenarios were already used for the grouping test. No risk score was computed on them, but the routine rule was seen to work there.
- The published method was made for many networks; our routine rule was found on data of this kind.
- Few attack alerts remain after joining repeats (31 and 13 in development).
- It says how alerts are ordered, not how many attacks are found or how many tickets are opened.

## Final result on the six scenarios
**The main test is not significant.** Ours is better on average, but the test does not show that this is more than chance.

Tables: `eval/results/ait_ads_risk_final.md`. AUROC, each attack step counting the same:

| Method | fox | harrison | santos | wardbeck | wheeler | wilson | Mean | Attack in the top 10% | Attack in the top 1% |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Ours with machines** | 99.8% | 99.6% | 99.6% | 98.2% | 99.9% | 96.5% | **98.9%** | 98% | 92% |
| **Published, past only** (the rival) | 93.0% | 79.8% | 80.7% | 98.1% | 83.4% | 98.8% | **89.0%** | 80% | 62% |
| Routine alerts last, then rule level | 98.4% | 99.3% | 99.1% | 96.2% | 99.2% | 93.6% | 97.6% | 98% | 48% |
| Rarity only, past only | 98.5% | 91.1% | 92.2% | 99.3% | 99.1% | 99.3% | 96.6% | 95% | 83% |
| Published, looks 12 h ahead | 99.0% | 87.6% | 83.6% | 99.9% | 98.9% | 99.0% | 94.7% | 93% | 79% |
| Published without rarity, past only | 79.9% | 64.7% | 69.0% | 88.9% | 67.7% | 86.1% | 76.1% | 53% | 39% |
| Rule level only | 65.3% | 71.3% | 69.2% | 60.9% | 54.6% | 60.4% | 63.6% | 46% | 33% |
| Ours as it was | 56.9% | 45.6% | 44.9% | 60.6% | 54.7% | 55.9% | 53.1% | 22% | 0% |
| Number of alerts on the machine in 1 h | 28.8% | 9.8% | 14.1% | 17.9% | 9.6% | 16.7% | 16.1% | 0% | 0% |

- **Main test: +10.0 points against the published method with the past only** (95% interval -0.3 to +20.2), p = 0.094. Per attack: fox +6.8, harrison +19.8, santos +18.9, wardbeck +0.2, wheeler +16.5, **wilson -2.3**. With six pairs, the test reaches p below 0.05 only if all six point the same way.
- **Against the plan:** we expected 3 to 8 points. The average is higher, but the gain differs much more between the attacks than we thought: large on three, about nothing on wardbeck, a small loss on wilson.
- **Very simple methods come close.** "Routine alerts last, then rule level" reaches 97.6%, 1.3 points less than ours (interval +0.3 to +2.4). Rarity alone reaches 96.6%, 2.4 points less (-2.4 to +7.2), and is better than ours on wardbeck and wilson. No test was planned for these, so no claim is made from them.
- **The published method that looks 12 hours ahead** reaches 94.7%; the difference to ours is not clear (-3.9 to +12.4), and it is better than ours on wardbeck and wilson. A running system cannot look ahead.
- **Where adding up risk may help is the very top of the list:** 92% of the attack is in the top 1%, against 48% for "routine alerts last" and 83% for rarity alone. This is a description, not a tested result.
- **Most of the gain comes from setting routine alerts apart**, as in development, not from adding up risk.
- **Without machines our score is no better than guessing here** (53.1%). The score of the bank does not carry over to a company network by itself.

**What may be claimed:** "On six recorded attacks by other researchers, our score with machines put attack alerts above ordinary ones with an AUROC of 98.9%, against 89.0% for a published method that also uses only the past. It was better on five of six, but the difference is not statistically significant (p 0.094), and a simple rule, routine alerts last, reaches 97.6%." **Not:** that our score is proven better than the published method.

**Limits**
- One attack plan in one kind of simulated company network, not a bank. Six runs of it are not six independent proofs.
- The published method runs without its fifth part (aperiodicity) and with the past only. So this is not the full method of the paper.
- The routine rule was found on data of this kind and was already seen to work on these six scenarios in the grouping test.
- Few attack alerts: 25 to 38 per recording, in 5 to 7 steps.
- It measures the order of the alerts, not how many attacks are found.

Nothing was tuned or run again after this result. The result file names commit `8385a32`; the plan was frozen in `ff431db`. Between the two only `PROGRESS.md` changed.

## Repeat it
```
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py reproduce
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py settings
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py develop
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py final --final
```
`final` refuses to run twice.
