# Correlation rules: version 1 against version 2 (P8.7)

- **Event-level lab only**, and a weak hold-out: the same author wrote the attacks and the rules, and knew the weak points of version 1 when writing them.
- The new attacks H1 to H6 (`lab/held_out_v2`) were written and committed before version 2 was designed. Run once, after version 2 was frozen.
- The known attacks are those that version 2 was developed on; only the seeds are new. They show that nothing got worse, not how version 2 does on unknown attacks.
- Version 1 is the version of the final evaluation (P8.6). Those results are unchanged.
- Differences in points of BCubed F1, paired by seed, with a 95% t interval. p: exact two-sided sign-flip test over seeds, corrected with Holm over the four tests.

## Main tests

One value per seed: the mean over all streams and speeds.

| Attacks | Version 2 minus | Difference | p, corrected |
|---|---|---|---:|
| new attacks | version 1 | +27.2 (+21.8 to +32.6) | 0.008 |
| new attacks | same source IP | +36.9 (+33.6 to +40.3) | 0.008 |
| known attacks, new seeds | version 1 | +12.1 (+11.3 to +13.0) | 0.008 |
| known attacks, new seeds | same source IP | +14.2 (+13.5 to +14.9) | 0.008 |

## Per stream

| Stream | Speed | Alerts | same source IP | version 1 | version 2 | Version 2 minus 1 | Incidents, 1 and 2 | Mixing attacks, 1 and 2 |
|---|---|---:|---|---|---|---|---:|---:|
| new attacks | fast | 196.2 | 57.4% (54.2 to 60.5) | 64.1% (57.5 to 70.6) | 93.1% (90.1 to 96.0) | +29.0 (+21.4 to +36.6) | 28.3, 11.9 | 1.2, 1.2 |
| new attacks | normal | 160.9 | 49.4% (46.7 to 52.1) | 59.6% (51.4 to 67.8) | 96.8% (94.2 to 99.3) | +37.2 (+28.4 to +46.1) | 27.0, 8.6 | 1.0, 1.0 |
| new attacks | low-and-slow | 33.1 | 65.2% (62.3 to 68.2) | 77.6% (75.1 to 80.2) | 93.0% (90.6 to 95.3) | +15.3 (+14.9 to +15.8) | 12.3, 9.8 | 0.0, 0.0 |
| normal load | fast | 142.2 | 74.4% (73.7 to 75.1) | 72.4% (69.4 to 75.5) | 93.4% (92.4 to 94.3) | +20.9 (+17.9 to +24.0) | 13.7, 11.1 | 1.1, 1.0 |
| normal load | normal | 107.1 | 74.0% (73.6 to 74.5) | 72.7% (70.5 to 74.9) | 94.7% (93.3 to 96.0) | +21.9 (+19.9 to +24.0) | 12.4, 8.0 | 1.0, 0.9 |
| normal load | low-and-slow | 64.1 | 91.6% (90.3 to 93.0) | 89.2% (87.5 to 90.8) | 95.6% (93.4 to 97.7) | +6.4 (+4.5 to +8.3) | 10.3, 9.0 | 0.2, 0.1 |
| shared addresses | fast | 140.9 | 65.7% (64.0 to 67.5) | 68.2% (65.2 to 71.1) | 89.4% (88.0 to 90.8) | +21.3 (+18.0 to +24.5) | 19.3, 15.3 | 1.4, 0.8 |
| shared addresses | normal | 105.8 | 67.3% (65.8 to 68.7) | 67.0% (64.6 to 69.4) | 90.5% (89.2 to 91.7) | +23.5 (+20.8 to +26.1) | 18.3, 13.8 | 1.2, 0.6 |
| shared addresses | low-and-slow | 64.0 | 86.7% (82.9 to 90.5) | 85.7% (81.6 to 89.8) | 90.7% (86.4 to 95.1) | +5.1 (+2.5 to +7.6) | 9.7, 7.9 | 0.7, 0.8 |
| crowded | fast | 302.2 | 67.8% (67.2 to 68.4) | 68.3% (65.5 to 71.2) | 76.5% (73.9 to 79.1) | +8.1 (+7.0 to +9.3) | 18.9, 20.0 | 2.5, 2.3 |
| crowded | normal | 230.5 | 65.3% (64.6 to 66.0) | 69.9% (68.0 to 71.8) | 76.6% (73.6 to 79.7) | +6.7 (+4.6 to +8.8) | 15.9, 14.4 | 2.3, 2.1 |
| crowded | low-and-slow | 133.7 | 76.7% (75.9 to 77.5) | 76.9% (73.4 to 80.3) | 84.2% (80.6 to 87.7) | +7.3 (+5.1 to +9.5) | 19.5, 17.0 | 0.9, 0.9 |
| C7 | fast | 18.0 | 71.0% | 63.3% | 71.0% | +7.7 | 2.0, 3.0 | 0.0, 0.0 |
| C7 | normal | 18.0 | 71.0% | 63.3% | 71.0% | +7.7 | 2.0, 3.0 | 0.0, 0.0 |
| bank cases | fast | 27.2 | 77.2% (76.9 to 77.5) | 68.2% (64.8 to 71.6) | 82.5% (76.4 to 88.7) | +14.3 (+10.4 to +18.3) | 5.5, 4.7 | 0.1, 0.1 |
| bank cases | normal | 22.1 | 72.2% (71.9 to 72.4) | 64.1% (60.7 to 67.4) | 78.1% (72.8 to 83.4) | +14.0 (+12.0 to +16.0) | 5.5, 4.5 | 0.1, 0.1 |
| bank cases | low-and-slow | 21.0 | 71.6% (70.9 to 72.4) | 64.1% (61.0 to 67.2) | 69.3% (66.6 to 71.9) | +5.1 (+2.3 to +8.0) | 5.6, 6.9 | 0.1, 0.1 |
| changing addresses | fast | 103.7 | 44.8% (43.2 to 46.3) | 68.5% (66.4 to 70.7) | 76.2% (75.0 to 77.5) | +7.7 (+5.5 to +9.9) | 20.8, 23.6 | 0.7, 0.6 |
| changing addresses | normal | 86.3 | 39.9% (37.2 to 42.7) | 70.5% (68.6 to 72.5) | 76.2% (75.0 to 77.3) | +5.6 (+3.8 to +7.4) | 20.3, 22.0 | 0.8, 0.6 |
| changing addresses | low-and-slow | 59.3 | 23.1% (20.3 to 25.9) | 78.2% (76.6 to 79.8) | 80.4% (79.3 to 81.4) | +2.1 (+1.4 to +2.9) | 18.3, 19.6 | 0.0, 0.0 |
| under the limits | fast | 33.6 | 81.0% (76.1 to 85.8) | 66.5% (59.8 to 73.1) | 81.0% (76.1 to 85.8) | +14.5 (+12.0 to +16.9) | 4.5, 6.3 | 0.0, 0.0 |
| under the limits | normal | 11.0 | 99.0% (97.5 to 100.0) | 97.4% (94.7 to 100.0) | 99.0% (97.5 to 100.0) | +1.7 (+0.1 to +3.2) | 2.4, 2.8 | 0.0, 0.0 |
| under the limits | low-and-slow | 9.0 | 100.0% | 100.0% | 100.0% | +0.0 | 1.0, 1.0 | 0.0, 0.0 |
| encoded payloads | fast | 151.2 | 71.3% (70.9 to 71.7) | 68.2% (65.9 to 70.5) | 89.6% (88.6 to 90.7) | +21.5 (+19.6 to +23.3) | 11.9, 8.8 | 0.3, 0.0 |
| encoded payloads | normal | 115.3 | 71.2% (70.7 to 71.7) | 69.8% (67.6 to 72.0) | 91.8% (90.7 to 93.0) | +22.0 (+19.8 to +24.3) | 11.7, 7.5 | 0.2, 0.0 |
| encoded payloads | low-and-slow | 56.6 | 90.6% (89.1 to 92.1) | 88.0% (86.1 to 90.0) | 95.2% (93.0 to 97.4) | +7.2 (+5.0 to +9.3) | 7.5, 6.3 | 0.0, 0.0 |
| payloads that need evaluation | fast | 145.2 | 70.0% (69.6 to 70.4) | 66.8% (64.4 to 69.2) | 89.2% (88.1 to 90.3) | +22.4 (+20.5 to +24.3) | 11.9, 8.8 | 0.3, 0.0 |
| payloads that need evaluation | normal | 109.3 | 69.3% (68.8 to 69.8) | 68.0% (65.7 to 70.4) | 91.4% (90.1 to 92.6) | +23.3 (+20.9 to +25.8) | 11.7, 7.5 | 0.2, 0.0 |
| payloads that need evaluation | low-and-slow | 50.6 | 89.4% (87.7 to 91.1) | 86.6% (84.4 to 88.7) | 94.6% (92.1 to 97.1) | +8.0 (+5.6 to +10.4) | 7.5, 6.3 | 0.0, 0.0 |
| reversed order | fast | 160.2 | 73.0% (72.6 to 73.4) | 64.7% (62.0 to 67.4) | 89.3% (86.8 to 91.8) | +24.6 (+22.1 to +27.1) | 14.6, 8.7 | 0.4, 0.1 |
| reversed order | normal | 124.3 | 73.6% (73.2 to 74.0) | 66.4% (64.2 to 68.6) | 92.4% (91.3 to 93.5) | +26.0 (+23.6 to +28.3) | 14.5, 7.5 | 0.2, 0.0 |
| reversed order | low-and-slow | 65.6 | 92.0% (90.6 to 93.3) | 80.3% (78.8 to 81.7) | 95.9% (94.0 to 97.8) | +15.6 (+14.0 to +17.2) | 10.5, 6.3 | 0.0, 0.0 |
| everything at once | fast | 36.8 | 56.8% (53.9 to 59.8) | 63.2% (56.1 to 70.2) | 77.0% (71.8 to 82.3) | +13.8 (+9.7 to +17.9) | 5.9, 8.3 | 0.5, 0.4 |
| everything at once | normal | 12.7 | 39.7% (36.6 to 42.8) | 85.5% (81.2 to 89.8) | 88.0% (84.7 to 91.3) | +2.5 (-0.7 to +5.7) | 4.3, 4.6 | 0.5, 0.4 |
| everything at once | low-and-slow | 3.0 | 52.1% (47.3 to 57.0) | 52.1% (47.3 to 57.0) | 52.1% (47.3 to 57.0) | +0.0 | 2.9, 2.9 | 0.0, 0.0 |

## Each new attack

Share of an attack's alerts in its largest incident, and the number of incidents it is spread over: version 1, version 2.

| Attack | Speed | Alerts | In the largest incident | Incidents |
|---|---|---:|---|---|
| H1 | fast | 13.9 | 84%, 100% | 2.0, 1.0 |
| H2 | fast | 105.6 | 37%, 100% | 16.2, 1.1 |
| H3 | fast | 14.0 | 71%, 100% | 2.0, 1.0 |
| H4 | fast | 5.0 | 100%, 100% | 1.0, 1.0 |
| H5 | fast | 19.4 | 100%, 100% | 1.0, 1.0 |
| H6 | fast | 22.4 | 87%, 100% | 2.0, 1.0 |
| H1 | normal | 7.6 | 67%, 100% | 2.0, 1.0 |
| H2 | normal | 98.6 | 37%, 100% | 16.6, 1.1 |
| H3 | normal | 14.0 | 71%, 100% | 2.0, 1.0 |
| H4 | normal | 5.0 | 100%, 100% | 1.0, 1.0 |
| H5 | normal | 8.7 | 100%, 100% | 1.0, 1.0 |
| H6 | normal | 22.4 | 87%, 100% | 2.0, 1.0 |
| H1 | low-and-slow | 2.1 | 100%, 100% | 1.0, 1.0 |
| H2 | low-and-slow | 6.9 | 47%, 51% | 4.3, 3.7 |
| H3 | low-and-slow | 14.0 | 71%, 100% | 2.0, 1.0 |
| H5 | low-and-slow | 4.0 | 100%, 100% | 1.0, 1.0 |
| H6 | low-and-slow | 4.0 | 75%, 100% | 2.0, 1.0 |

Code version `73ba50a2083f`, seeds 31 to 40.
