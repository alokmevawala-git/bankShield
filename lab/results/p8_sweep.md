# Sweep of the ticket limit, and precision-recall (P8.3, P8.4)

Development campaigns, seeds 11 to 20, 4 streams and 3 speeds, all with the same weight. Limits in use in bold; they were chosen on seeds 1 to 5 and **not** changed because of this sweep.

- **Event-level lab only.** The author wrote the attacks, the rules and the engine.
- Alerts alone find 80.7% of the attacks (58.3% low-and-slow).
- *Precision*: share of the extra tickets that belong to an attack. *Recall*: share of the attacks missed by the alerts (128 over all runs) that the tickets find. Both pooled over runs, so they have no interval.
- The precision depends on how much ordinary traffic the lab makes. It is not the precision to expect in a bank.

Charts: `p8_sweep.svg`, `p8_precision_recall.svg`.

## Accumulated risk

| Ticket at | Attacks found | Low-and-slow only | False tickets per run | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 20 | 99.4% | 99.2% | 7.34 | 61.6% | 94.5% |
| 30 | 99.4% | 99.2% | 3.65 | 72.0% | 95.3% |
| 40 | 99.4% | 99.2% | 2.12 | 65.7% | 94.5% |
| 50 | 99.2% | 98.9% | 1.30 | 73.9% | 93.0% |
| 60 | 99.1% | 98.6% | 0.71 | 82.2% | 92.2% |
| **70** | 98.2% | 96.9% | 0.47 | 84.7% | 85.2% |
| 80 | 95.0% | 91.9% | 0.29 | 86.4% | 57.8% |
| 90 | 93.2% | 88.6% | 0.16 | 90.9% | 43.0% |
| 100 | 92.0% | 86.1% | 0.12 | 91.7% | 32.8% |
| 110 | 90.2% | 85.6% | 0.11 | 92.1% | 17.2% |
| 120 | 88.3% | 80.3% | 0.18 | 84.6% | 14.1% |
| 130 | 85.4% | 71.4% | 0.11 | 88.3% | 7.8% |
| 140 | 84.4% | 68.3% | 0.04 | 94.4% | 5.5% |
| 150 | 82.6% | 63.3% | 0.01 | 98.9% | 3.1% |
| 160 | 82.6% | 63.3% | 0.00 | 100.0% | 3.1% |
| 170 | 81.7% | 60.8% | 0.01 | 98.5% | 1.6% |
| 180 | 80.8% | 58.3% | 0.02 | 96.0% | 0.8% |
| 190 | 80.7% | 58.3% | 0.00 | 100.0% | 0.0% |
| 200 | 80.7% | 58.3% | 0.00 | 100.0% | 0.0% |

## Simple count in 720 h

| Ticket at | Attacks found | Low-and-slow only | False tickets per run | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 1 | 99.4% | 99.2% | 31.61 | 42.3% | 94.5% |
| 2 | 95.6% | 93.6% | 11.16 | 62.9% | 62.5% |
| 3 | 97.8% | 96.1% | 4.91 | 70.3% | 81.2% |
| 4 | 97.0% | 95.3% | 2.02 | 81.4% | 75.0% |
| **5** | 95.3% | 93.3% | 0.83 | 82.0% | 60.2% |
| 6 | 95.0% | 92.5% | 0.39 | 90.0% | 57.8% |
| 7 | 94.6% | 91.7% | 0.34 | 91.4% | 54.7% |
| 8 | 94.6% | 91.7% | 0.25 | 92.7% | 54.7% |
| 9 | 93.0% | 89.7% | 0.18 | 93.7% | 40.6% |
| 10 | 92.1% | 88.9% | 0.14 | 94.0% | 33.6% |
| 11 | 91.3% | 87.5% | 0.11 | 94.1% | 26.6% |
| 12 | 89.4% | 83.6% | 0.12 | 92.1% | 17.2% |
| 13 | 81.8% | 61.1% | 0.10 | 90.7% | 8.6% |
| 14 | 81.1% | 59.4% | 0.12 | 85.6% | 3.1% |
| 15 | 81.4% | 60.3% | 0.08 | 88.8% | 5.5% |
