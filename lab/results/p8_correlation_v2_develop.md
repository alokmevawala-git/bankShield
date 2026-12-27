# Correlation rules, version 2: choosing the additions (P8.7)

- **Event-level lab only.** The author wrote the attacks and the rules. All attacks here are development attacks, also those of P8.2, whose results led to version 2. Seeds 1 to 5.
- The new held-out attacks were written before version 2 was designed and were not run here.
- *Mean*: BCubed F1 over all streams and speeds, each counting the same. *Best* and *worst*: largest change against version 1 in one stream and speed, in points.

| Method | Mean F1 | Against version 1 | Best | Worst | Incidents mixing attacks, per run |
|---|---:|---:|---|---|---:|
| same source IP | 70.0% | -4.3 | +15.0 (under the limits, fast) | -54.7 (changing addresses, low-and-slow) | 0.15 |
| version 1 | 74.4% | +0.0 | +0.0 (normal load, fast) | +0.0 (normal load, fast) | 0.41 |
| version 2 | 85.1% | +10.8 | +23.8 (reversed order, fast) | +0.0 (under the limits, low-and-slow) | 0.33 |
| version 1 + owner and intruder apart | 77.3% | +2.9 | +15.0 (under the limits, fast) | +0.0 (C7, fast) | 0.36 |
| version 1 + paying victims do not connect cases | 74.9% | +0.5 | +7.7 (C7, fast) | +0.0 (normal load, fast) | 0.39 |
| version 1 + one spray from many addresses | 79.6% | +5.2 | +15.0 (reversed order, fast) | -0.2 (crowded, fast) | 0.39 |
| version 1 + follow the money | 74.9% | +0.5 | +8.6 (bank cases, normal) | +0.0 (normal load, fast) | 0.41 |
| version 1 + step order only shown | 74.9% | +0.5 | +9.7 (reversed order, low-and-slow) | -2.9 (shared addresses, fast) | 0.41 |
| version 2 without owner and intruder apart | 80.9% | +6.6 | +18.9 (reversed order, fast) | -0.2 (crowded, fast) | 0.38 |
| version 2 without paying victims do not connect cases | 84.1% | +9.7 | +23.8 (reversed order, fast) | +0.0 (C7, fast) | 0.34 |
| version 2 without one spray from many addresses | 79.5% | +5.1 | +15.0 (under the limits, fast) | +0.0 (under the limits, low-and-slow) | 0.34 |
| version 2 without follow the money | 84.6% | +10.2 | +23.8 (reversed order, fast) | +0.0 (under the limits, low-and-slow) | 0.33 |
| version 2 without step order only shown | 84.6% | +10.3 | +20.4 (payloads that need evaluation, fast) | +0.0 (under the limits, low-and-slow) | 0.33 |
| version 2, 1 shared victims | 85.7% | +11.4 | +23.8 (reversed order, fast) | +0.0 (under the limits, low-and-slow) | 0.33 |
| version 2, 3 shared victims | 81.6% | +7.2 | +15.1 (reversed order, fast) | +0.0 (under the limits, low-and-slow) | 0.33 |

## Per stream

BCubed F1, mean over seeds.

| Stream | Speed | same source IP | version 1 | version 2 |
|---|---|---:|---:|---:|
| normal load | fast | 73.5% | 74.2% | 91.6% |
| normal load | normal | 73.5% | 75.3% | 91.6% |
| normal load | low-and-slow | 89.7% | 87.9% | 95.5% |
| shared addresses | fast | 63.9% | 68.5% | 85.6% |
| shared addresses | normal | 64.6% | 70.6% | 86.8% |
| shared addresses | low-and-slow | 82.8% | 80.1% | 88.0% |
| crowded | fast | 67.3% | 70.9% | 77.1% |
| crowded | normal | 64.8% | 71.5% | 79.1% |
| crowded | low-and-slow | 76.4% | 82.2% | 89.6% |
| C7 | fast | 71.0% | 63.3% | 71.0% |
| C7 | normal | 71.0% | 63.3% | 71.0% |
| bank cases | fast | 77.0% | 69.2% | 82.5% |
| bank cases | normal | 72.3% | 65.3% | 79.7% |
| bank cases | low-and-slow | 70.8% | 64.5% | 69.9% |
| changing addresses | fast | 42.1% | 71.9% | 74.4% |
| changing addresses | normal | 38.8% | 72.5% | 77.1% |
| changing addresses | low-and-slow | 23.7% | 78.4% | 78.4% |
| under the limits | fast | 79.1% | 64.0% | 79.1% |
| under the limits | normal | 98.2% | 97.3% | 98.2% |
| under the limits | low-and-slow | 100.0% | 100.0% | 100.0% |
| encoded payloads | fast | 70.5% | 72.4% | 91.9% |
| encoded payloads | normal | 71.0% | 74.7% | 91.9% |
| encoded payloads | low-and-slow | 88.7% | 87.7% | 96.0% |
| payloads that need evaluation | fast | 69.1% | 71.1% | 91.5% |
| payloads that need evaluation | normal | 69.1% | 73.3% | 91.5% |
| payloads that need evaluation | low-and-slow | 87.2% | 86.2% | 95.5% |
| reversed order | fast | 72.5% | 68.5% | 92.3% |
| reversed order | normal | 73.4% | 71.2% | 92.5% |
| reversed order | low-and-slow | 90.3% | 79.7% | 96.6% |
| everything at once | fast | 56.7% | 64.0% | 78.8% |
| everything at once | normal | 38.3% | 85.8% | 85.8% |
| everything at once | low-and-slow | 54.3% | 54.3% | 54.3% |

Code version `d2c406ac6eb4`, seeds 1 to 5.
