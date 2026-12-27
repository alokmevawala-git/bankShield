# Which alerts first? Accumulated risk on recorded attacks by other people: AIT-ADS, six scenarios

- Data: Landauer et al. 2024, arXiv 2308.12627, CC BY 4.0. Published method: Uetz et al. 2026, arXiv 2609.02465. Plan, frozen before this run: `improvement/AIT_ADS_RISK.md`. One run, nothing was tuned afterwards.
- Alerts of Wazuh and Suricata, the same alert again within 60 s joined, each attack step counting the same. Intervals: 95% t interval over the attacks.
- The six attacks follow one plan, so they are not six independent proofs. A company network, not a bank. Not event-level lab data: these alerts come from real tools in a simulated network.

## Main test

ours with machines minus published, past only: **+10.0 (-0.3 to +20.2) points of AUROC**, exact paired sign-flip test p = 0.094 (6 pairs, so the smallest possible p is 0.031). Per attack: fox +6.8, harrison +19.8, santos +18.9, wardbeck +0.2, wheeler +16.5, wilson -2.3.

## All methods

Means over the attacks. AUROC: chance that an attack alert stands above an ordinary one; 50% is guessing.

| Method | AUROC | Attack in the top 10% | Attack in the top 1% | AUROC, every alert the same | ours with machines minus this, AUROC |
|---|---:|---:|---:|---:|---|
| rule level only | 63.6% | 46% | 33% | 72.8% | +35.3 (+29.1 to +41.6) |
| alerts on the machine in 1 h | 16.1% | 0% | 0% | 22.4% | +82.8 (+75.1 to +90.5) |
| published, past only | 89.0% | 80% | 62% | 92.6% | +10.0 (-0.3 to +20.2) |
| published, looks 12 h ahead | 94.7% | 93% | 79% | 97.0% | +4.3 (-3.9 to +12.4) |
| published without rarity, past only | 76.1% | 53% | 39% | 81.0% | +22.9 (+11.0 to +34.8) |
| rarity only, past only | 96.6% | 95% | 83% | 97.2% | +2.4 (-2.4 to +7.2) |
| routine alerts last, then rule level | 97.6% | 98% | 48% | 98.2% | +1.3 (+0.3 to +2.4) |
| ours as it was | 53.1% | 22% | 0% | 57.3% | +45.8 (+38.4 to +53.2) |
| ours with machines | 98.9% | 98% | 92% | 99.2% |  |

AUROC for each attack:

| Method | fox | harrison | santos | wardbeck | wheeler | wilson |
|---|---:|---:|---:|---:|---:|---:|
| rule level only | 65.3% | 71.3% | 69.2% | 60.9% | 54.6% | 60.4% |
| alerts on the machine in 1 h | 28.8% | 9.8% | 14.1% | 17.9% | 9.6% | 16.7% |
| published, past only | 93.0% | 79.8% | 80.7% | 98.1% | 83.4% | 98.8% |
| published, looks 12 h ahead | 99.0% | 87.6% | 83.6% | 99.9% | 98.9% | 99.0% |
| published without rarity, past only | 79.9% | 64.7% | 69.0% | 88.9% | 67.7% | 86.1% |
| rarity only, past only | 98.5% | 91.1% | 92.2% | 99.3% | 99.1% | 99.3% |
| routine alerts last, then rule level | 98.4% | 99.3% | 99.1% | 96.2% | 99.2% | 93.6% |
| ours as it was | 56.9% | 45.6% | 44.9% | 60.6% | 54.7% | 55.9% |
| ours with machines | 99.8% | 99.6% | 99.6% | 98.2% | 99.9% | 96.5% |
| *scored alerts* | 8,950 | 13,505 | 12,714 | 15,661 | 23,341 | 23,762 |
| *attack alerts, steps* | 32, 6 | 33, 6 | 28, 7 | 25, 5 | 34, 5 | 38, 5 |
