# Alert grouping on recorded attacks by other people: AIT-ADS, six unseen scenarios

- Data: Landauer et al. 2024, arXiv 2308.12627, CC BY 4.0. Plan, frozen before this run: `improvement/AIT_ADS_FIT.md`. One run, nothing was tuned afterwards.
- BCubed over the labelled attack alerts, each attack step counting the same. Intervals: 95% t interval over the attacks.
- The six attacks follow one plan, so they are not six independent proofs. A company network, not a bank. Not event-level lab data: these alerts come from real tools in a simulated network.
- "Routine apart", "+ machines": a rule that fired 5 times on a machine within 24 h is routine there.

## Main test

version 2 + machines minus same machine, 1 h, each recording alone: **+19.0 (+14.9 to +23.1) points of F1**, exact paired sign-flip test p = 0.031 (6 pairs, so the smallest possible p is 0.031). Per attack: fox +22.0, harrison +11.6, santos +19.3, wardbeck +18.6, wheeler +19.9, wilson +22.6.

## Each recording alone

Means over the attacks.

| Method | F1 | Precision | Recall | Attack steps in the best incident | Ordinary and foreign alerts in it | Incidents per recording | version 2 + machines minus this, F1 |
|---|---:|---:|---:|---:|---:|---:|---|
| one incident per alert | 3.6% | 100.0% | 1.8% | 12% | 0 of 1 | 24,651 | +65.1 (+56.8 to +73.4) |
| time only, 15 min | 2.2% | 1.1% | 81.9% | 90% | 7,192 of 7,241 | 33 | +66.5 (+58.6 to +74.5) |
| same machine, 1 h | 49.7% | 69.8% | 38.7% | 73% | 5 of 36 | 214 | +19.0 (+14.9 to +23.1) |
| same address, 1 h | 26.9% | 59.2% | 17.6% | 49% | 204 of 225 | 3,006 | +41.8 (+32.8 to +50.7) |
| time only, 15 min, routine apart | 59.8% | 84.2% | 48.1% | 67% | 4 of 37 | 1,933 | +9.0 (-1.4 to +19.3) |
| same machine, 1 h, routine apart | 52.5% | 88.2% | 37.7% | 73% | 1 of 32 | 822 | +16.2 (+11.3 to +21.0) |
| version 1 | 29.5% | 47.0% | 22.4% | 57% | 1,320 of 1,343 | 4,518 | +39.2 (+31.0 to +47.4) |
| version 2 | 27.1% | 48.1% | 19.0% | 49% | 1,295 of 1,316 | 4,557 | +41.6 (+32.4 to +50.9) |
| version 1 + machines | 68.7% | 80.0% | 60.7% | 73% | 11 of 54 | 784 | +0.0 |
| version 2 + machines | 68.7% | 80.0% | 60.7% | 73% | 11 of 54 | 784 |  |

F1 per attack:

| Method | fox | harrison | santos | wardbeck | wheeler | wilson |
|---|---:|---:|---:|---:|---:|---:|
| one incident per alert | 3.8% | 3.2% | 3.8% | 4.2% | 3.4% | 3.4% |
| time only, 15 min | 4.4% | 0.6% | 1.9% | 2.4% | 1.3% | 2.5% |
| same machine, 1 h | 50.9% | 55.6% | 53.8% | 57.0% | 33.4% | 47.4% |
| same address, 1 h | 29.7% | 24.2% | 22.8% | 28.0% | 27.4% | 29.5% |
| time only, 15 min, routine apart | 76.9% | 57.3% | 57.3% | 55.2% | 55.2% | 56.7% |
| same machine, 1 h, routine apart | 53.7% | 58.8% | 56.4% | 59.9% | 38.6% | 47.9% |
| version 1 | 29.6% | 25.8% | 30.9% | 28.8% | 28.5% | 33.7% |
| version 2 | 29.6% | 25.8% | 22.8% | 28.8% | 28.5% | 26.9% |
| version 1 + machines | 72.9% | 67.3% | 73.1% | 75.6% | 53.3% | 70.1% |
| version 2 + machines | 72.9% | 67.3% | 73.1% | 75.6% | 53.3% | 70.1% |

## All recordings on the same days

Means over the attacks.

**Not run:** version 1, version 2, version 1 + machines, version 2 + machines. Reason: `improvement/AIT_ADS_FIT.md`.

| Method | F1 | Precision | Recall | Attack steps in the best incident | Ordinary and foreign alerts in it | Incidents | version 2 + machines minus this, F1 |
|---|---:|---:|---:|---:|---:|---:|---|
| one incident per alert | 3.6% | 100.0% | 1.8% | 12% | 0 of 1 | 147,904 |  |
| time only, 15 min | 0.4% | 0.2% | 96.9% | 98% | 119,715 of 119,769 | 8 |  |
| same machine, 1 h | 49.7% | 69.8% | 38.7% | 73% | 5 of 36 | 1,287 |  |
| same address, 1 h | 26.9% | 59.2% | 17.6% | 49% | 204 of 225 | 16,913 |  |
| time only, 15 min, routine apart | 31.9% | 29.2% | 59.4% | 76% | 182 of 220 | 11,046 |  |
| same machine, 1 h, routine apart | 52.5% | 88.2% | 37.7% | 73% | 1 of 32 | 4,931 |  |

F1 per attack:

| Method | fox | harrison | santos | wardbeck | wheeler | wilson |
|---|---:|---:|---:|---:|---:|---:|
| one incident per alert | 3.8% | 3.2% | 3.8% | 4.2% | 3.4% | 3.4% |
| time only, 15 min | 0.1% | 0.1% | 0.1% | 2.0% | 0.1% | 0.1% |
| same machine, 1 h | 50.9% | 55.6% | 53.8% | 57.0% | 33.4% | 47.4% |
| same address, 1 h | 29.7% | 24.2% | 22.8% | 28.0% | 27.4% | 29.5% |
| time only, 15 min, routine apart | 24.7% | 29.8% | 20.8% | 53.9% | 33.1% | 29.1% |
| same machine, 1 h, routine apart | 53.7% | 58.8% | 56.4% | 59.9% | 38.6% | 47.9% |
