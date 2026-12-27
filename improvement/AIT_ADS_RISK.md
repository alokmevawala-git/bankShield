# Which alerts first? Our risk score against a published method, on attacks by other people (2026-12-28)

**Question:** an analyst has little time. Does the accumulated risk put the alerts of a real attack at the top of the list, better than a published method?

The first part (method, development, plan) was written and committed **before** the final run on six scenarios. The result is at the end.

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

## Repeat it
```
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py reproduce
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py settings
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py develop
backend\.venv-win\Scripts\python -I eval\ait_ads_risk.py final --final
```
`final` refuses to run twice.
