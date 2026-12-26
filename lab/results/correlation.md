# Correlation against simpler methods (P4.6, P4.7)

Development campaigns, seeds 11 to 20, which were not used to choose the settings. Mean over seeds with a 95% t interval.

- **Event-level lab only.** The author wrote the campaigns, the rules and the engine. The campaigns are the ones the settings were chosen on; only the seeds are new.
- C2 and C4 are held out and were not run (P8.6).
- Precision counts every false alert inside an incident as an error, even when it is the victim's own activity.
- *Normal load*: every attacker has an address nobody else uses, which favours grouping by IP.
- *Shared addresses*: customers, staff and most attackers sit behind 3 shared addresses, as with a mobile carrier.
- *Crowded*: two attacks of every kind at once on the same 60 customers, which is far worse than normal. The two insider copies use one account and count as one attack.

## normal load

| Speed | Method | Alerts | Incidents | Alerts per incident | BCubed precision | Precision, attack alerts only | BCubed recall | F1 | Incidents mixing attacks, per run |
|---|---|---:|---:|---:|---|---|---|---|---:|
| fast | one incident per alert (before P4) | 142.0 | 142.0 | 1.0 | 100.0% | 100.0% | 18.6% (15.4 to 21.8) | 31.2% (26.7 to 35.7) | 0.0 |
| fast | same source IP | 142.0 | 18.5 | 7.7 | 89.6% (86.2 to 93.1) | 100.0% | 63.3% (61.2 to 65.4) | 74.1% (73.6 to 74.6) | 0.0 |
| fast | all entities, no weak or strong evidence | 142.0 | 5.6 | 25.4 | 56.3% (50.4 to 62.2) | 71.7% (65.0 to 78.5) | 95.8% (90.9 to 100.0) | 70.2% (66.9 to 73.6) | 2.3 |
| fast | without tactic order | 142.0 | 13.8 | 10.3 | 78.1% (73.2 to 82.9) | 96.5% (93.3 to 99.7) | 68.5% (65.2 to 71.7) | 72.8% (69.8 to 75.8) | 1.2 |
| fast | full engine | 142.0 | 13.8 | 10.3 | 78.1% (73.2 to 82.9) | 96.5% (93.3 to 99.7) | 68.5% (65.2 to 71.7) | 72.8% (69.8 to 75.8) | 1.2 |
| normal | one incident per alert (before P4) | 107.1 | 107.1 | 1.0 | 100.0% | 100.0% | 16.8% (13.5 to 20.2) | 28.5% (23.5 to 33.5) | 0.0 |
| normal | same source IP | 107.1 | 16.3 | 6.6 | 92.1% (88.4 to 95.8) | 100.0% | 62.0% (60.2 to 63.7) | 73.9% (73.6 to 74.3) | 0.0 |
| normal | all entities, no weak or strong evidence | 107.1 | 5.1 | 21.0 | 65.1% (60.3 to 69.8) | 78.9% (74.1 to 83.6) | 94.7% (89.7 to 99.8) | 76.7% (74.0 to 79.4) | 2.2 |
| normal | without tactic order | 107.1 | 12.1 | 8.9 | 82.8% (77.5 to 88.1) | 98.0% (98.0 to 98.0) | 68.7% (62.9 to 74.5) | 74.9% (69.9 to 79.9) | 1.0 |
| normal | full engine | 107.1 | 12.1 | 8.9 | 82.8% (77.5 to 88.1) | 98.0% (98.0 to 98.0) | 68.7% (62.9 to 74.5) | 74.9% (69.9 to 79.9) | 1.0 |
| low-and-slow | one incident per alert (before P4) | 64.6 | 64.6 | 1.0 | 100.0% | 100.0% | 15.5% (13.6 to 17.4) | 26.7% (23.9 to 29.5) | 0.0 |
| low-and-slow | same source IP | 64.6 | 11.3 | 5.7 | 97.5% (95.2 to 99.7) | 100.0% | 86.6% (83.5 to 89.8) | 91.6% (89.6 to 93.7) | 0.0 |
| low-and-slow | all entities, no weak or strong evidence | 64.6 | 8.2 | 7.9 | 88.1% (82.8 to 93.5) | 96.2% (92.7 to 99.8) | 92.2% (89.4 to 94.9) | 90.0% (86.6 to 93.3) | 0.7 |
| low-and-slow | without tactic order | 64.6 | 9.3 | 6.9 | 90.3% (86.2 to 94.3) | 98.5% (97.3 to 99.6) | 88.3% (84.0 to 92.5) | 89.0% (86.4 to 91.7) | 0.5 |
| low-and-slow | full engine | 64.6 | 9.3 | 6.9 | 90.3% (86.2 to 94.3) | 98.5% (97.3 to 99.6) | 88.3% (84.0 to 92.5) | 89.0% (86.4 to 91.7) | 0.5 |

## shared addresses

| Speed | Method | Alerts | Incidents | Alerts per incident | BCubed precision | Precision, attack alerts only | BCubed recall | F1 | Incidents mixing attacks, per run |
|---|---|---:|---:|---:|---|---|---|---|---:|
| fast | one incident per alert (before P4) | 140.9 | 140.9 | 1.0 | 100.0% | 100.0% | 17.9% (14.8 to 21.1) | 30.2% (25.7 to 34.7) | 0.0 |
| fast | same source IP | 140.9 | 10.7 | 13.2 | 67.7% (62.7 to 72.6) | 81.0% (76.6 to 85.4) | 63.1% (61.1 to 65.1) | 65.0% (63.4 to 66.6) | 2.3 |
| fast | all entities, no weak or strong evidence | 140.9 | 1.6 | 88.1 | 32.1% (25.2 to 39.0) | 41.4% (32.0 to 50.8) | 98.4% (96.6 to 100.0) | 47.6% (40.4 to 54.9) | 1.3 |
| fast | without tactic order | 140.9 | 18.5 | 7.6 | 76.4% (70.6 to 82.2) | 93.8% (88.7 to 98.9) | 62.4% (59.1 to 65.7) | 68.6% (64.8 to 72.3) | 1.4 |
| fast | full engine | 140.9 | 18.5 | 7.6 | 76.4% (70.6 to 82.2) | 93.8% (88.7 to 98.9) | 62.4% (59.1 to 65.7) | 68.6% (64.8 to 72.3) | 1.4 |
| normal | one incident per alert (before P4) | 105.8 | 105.8 | 1.0 | 100.0% | 100.0% | 15.9% (12.5 to 19.3) | 27.2% (22.0 to 32.3) | 0.0 |
| normal | same source IP | 105.8 | 10.7 | 9.9 | 74.1% (69.8 to 78.4) | 84.3% (80.6 to 88.0) | 61.5% (59.8 to 63.2) | 67.0% (65.8 to 68.3) | 1.9 |
| normal | all entities, no weak or strong evidence | 105.8 | 2.0 | 52.9 | 38.8% (29.1 to 48.5) | 47.0% (33.8 to 60.2) | 95.2% (91.1 to 99.2) | 53.8% (44.8 to 62.8) | 1.2 |
| normal | without tactic order | 105.8 | 17.1 | 6.2 | 82.2% (76.7 to 87.8) | 96.7% (95.3 to 98.2) | 61.4% (56.0 to 66.8) | 70.2% (65.1 to 75.3) | 1.3 |
| normal | full engine | 105.8 | 17.1 | 6.2 | 82.2% (76.7 to 87.8) | 96.7% (95.3 to 98.2) | 61.4% (56.0 to 66.8) | 70.2% (65.1 to 75.3) | 1.3 |
| low-and-slow | one incident per alert (before P4) | 64.6 | 64.6 | 1.0 | 100.0% | 100.0% | 15.5% (13.6 to 17.4) | 26.7% (23.9 to 29.5) | 0.0 |
| low-and-slow | same source IP | 64.6 | 9.7 | 6.7 | 87.9% (77.7 to 98.2) | 91.9% (82.9 to 100.0) | 86.6% (83.5 to 89.8) | 86.5% (80.5 to 92.6) | 0.9 |
| low-and-slow | all entities, no weak or strong evidence | 64.6 | 7.4 | 8.7 | 81.5% (69.2 to 93.7) | 88.5% (76.6 to 100.0) | 92.2% (89.4 to 94.9) | 85.6% (77.3 to 93.9) | 0.9 |
| low-and-slow | without tactic order | 64.6 | 8.4 | 7.7 | 82.8% (71.4 to 94.1) | 89.8% (79.1 to 100.0) | 88.0% (83.5 to 92.5) | 84.3% (77.1 to 91.6) | 0.9 |
| low-and-slow | full engine | 64.6 | 8.6 | 7.5 | 83.6% (72.3 to 94.9) | 90.7% (79.8 to 100.0) | 88.0% (83.5 to 92.5) | 84.7% (77.6 to 91.9) | 0.7 |

## crowded

| Speed | Method | Alerts | Incidents | Alerts per incident | BCubed precision | Precision, attack alerts only | BCubed recall | F1 | Incidents mixing attacks, per run |
|---|---|---:|---:|---:|---|---|---|---|---:|
| fast | one incident per alert (before P4) | 301.2 | 301.2 | 1.0 | 100.0% | 100.0% | 20.7% (18.9 to 22.5) | 34.2% (31.8 to 36.7) | 0.0 |
| fast | same source IP | 301.2 | 38.3 | 7.9 | 87.2% (85.3 to 89.0) | 100.0% | 55.5% (54.4 to 56.6) | 67.8% (67.3 to 68.3) | 0.0 |
| fast | all entities, no weak or strong evidence | 301.2 | 6.5 | 46.3 | 31.6% (30.1 to 33.2) | 46.3% (45.6 to 47.0) | 99.9% (99.6 to 100.0) | 48.0% (46.3 to 49.8) | 2.0 |
| fast | without tactic order | 301.2 | 16.6 | 18.1 | 54.8% (52.8 to 56.8) | 73.9% (71.2 to 76.7) | 94.7% (91.7 to 97.7) | 69.4% (67.5 to 71.2) | 2.4 |
| fast | full engine | 301.2 | 16.7 | 18.0 | 54.9% (52.8 to 56.9) | 73.9% (71.2 to 76.7) | 94.7% (91.7 to 97.7) | 69.4% (67.5 to 71.3) | 2.4 |
| normal | one incident per alert (before P4) | 230.2 | 230.2 | 1.0 | 100.0% | 100.0% | 20.6% (18.6 to 22.5) | 34.1% (31.4 to 36.7) | 0.0 |
| normal | same source IP | 230.2 | 32.4 | 7.1 | 87.1% (85.2 to 89.0) | 100.0% | 52.1% (50.7 to 53.5) | 65.2% (64.6 to 65.8) | 0.0 |
| normal | all entities, no weak or strong evidence | 230.2 | 6.5 | 35.4 | 38.7% (36.5 to 40.8) | 54.9% (54.3 to 55.5) | 99.8% (99.5 to 100.0) | 55.7% (53.4 to 58.0) | 2.0 |
| normal | without tactic order | 230.2 | 14.7 | 15.7 | 56.6% (55.1 to 58.2) | 75.6% (74.2 to 77.0) | 94.1% (90.9 to 97.2) | 70.7% (69.0 to 72.4) | 2.1 |
| normal | full engine | 230.2 | 14.7 | 15.7 | 56.6% (55.1 to 58.2) | 75.6% (74.2 to 77.0) | 94.1% (90.9 to 97.2) | 70.7% (69.0 to 72.4) | 2.1 |
| low-and-slow | one incident per alert (before P4) | 132.4 | 132.4 | 1.0 | 100.0% | 100.0% | 15.7% (14.6 to 16.7) | 27.1% (25.5 to 28.7) | 0.0 |
| low-and-slow | same source IP | 132.4 | 23.1 | 5.7 | 96.4% (95.1 to 97.6) | 100.0% | 64.9% (62.6 to 67.3) | 77.5% (75.9 to 79.1) | 0.0 |
| low-and-slow | all entities, no weak or strong evidence | 132.4 | 16.1 | 8.2 | 84.5% (81.8 to 87.2) | 94.5% (91.9 to 97.1) | 75.2% (66.1 to 84.3) | 79.1% (73.8 to 84.5) | 1.5 |
| low-and-slow | without tactic order | 132.4 | 18.7 | 7.1 | 88.1% (86.2 to 89.9) | 98.3% (97.5 to 99.1) | 71.9% (63.3 to 80.5) | 78.7% (73.7 to 83.7) | 0.8 |
| low-and-slow | full engine | 132.4 | 18.7 | 7.1 | 88.1% (86.2 to 89.9) | 98.3% (97.5 to 99.1) | 71.9% (63.3 to 80.5) | 78.7% (73.7 to 83.7) | 0.8 |

## C7

| Speed | Method | Alerts | Incidents | Alerts per incident | BCubed precision | Precision, attack alerts only | BCubed recall | F1 | Incidents mixing attacks, per run |
|---|---|---:|---:|---:|---|---|---|---|---:|
| fast | one incident per alert (before P4) | 18.0 | 18.0 | 1.0 | 100.0% | 100.0% | 27.8% | 43.5% | 0.0 |
| fast | same source IP | 18.0 | 3.0 | 6.0 | 83.3% | 100.0% | 61.9% | 71.0% | 0.0 |
| fast | all entities, no weak or strong evidence | 18.0 | 1.9 | 9.5 | 64.5% (63.8 to 65.2) | 100.0% | 65.7% (57.1 to 74.3) | 64.6% (61.7 to 67.6) | 0.0 |
| fast | without tactic order | 18.0 | 1.9 | 9.5 | 64.5% (63.8 to 65.2) | 100.0% | 65.7% (57.1 to 74.3) | 64.6% (61.7 to 67.6) | 0.0 |
| fast | full engine | 18.0 | 1.9 | 9.5 | 64.5% (63.8 to 65.2) | 100.0% | 65.7% (57.1 to 74.3) | 64.6% (61.7 to 67.6) | 0.0 |
| normal | one incident per alert (before P4) | 18.0 | 18.0 | 1.0 | 100.0% | 100.0% | 27.8% | 43.5% | 0.0 |
| normal | same source IP | 18.0 | 3.0 | 6.0 | 83.3% | 100.0% | 61.9% | 71.0% | 0.0 |
| normal | all entities, no weak or strong evidence | 18.0 | 1.9 | 9.5 | 64.5% (63.8 to 65.2) | 100.0% | 65.7% (57.1 to 74.3) | 64.6% (61.7 to 67.6) | 0.0 |
| normal | without tactic order | 18.0 | 1.9 | 9.5 | 64.5% (63.8 to 65.2) | 100.0% | 65.7% (57.1 to 74.3) | 64.6% (61.7 to 67.6) | 0.0 |
| normal | full engine | 18.0 | 1.9 | 9.5 | 64.5% (63.8 to 65.2) | 100.0% | 65.7% (57.1 to 74.3) | 64.6% (61.7 to 67.6) | 0.0 |
| low-and-slow | no alerts, so nothing to group | | | | | | | | |

## Full engine minus the simpler method, F1 in points

Paired by seed, with a 95% t interval. An interval that includes 0 means no clear difference. Many comparisons are shown and none is corrected for that.

| Stream | Speed | one incident per alert (before P4) | same source IP | all entities, no weak or strong evidence | without tactic order |
|---|---|---|---|---|---|
| normal load | fast | +41.6 (+34.6 to +48.6) | -1.3 (-4.5 to +1.9) | +2.5 (-1.4 to +6.4) | +0.0 |
| normal load | normal | +46.4 (+37.1 to +55.7) | +1.0 (-3.9 to +5.9) | -1.8 (-5.8 to +2.3) | +0.0 |
| normal load | low-and-slow | +62.3 (+57.7 to +67.0) | -2.6 (-4.5 to -0.7) | -0.9 (-3.8 to +2.0) | +0.0 |
| shared addresses | fast | +38.4 (+31.3 to +45.4) | +3.6 (-0.3 to +7.4) | +20.9 (+11.4 to +30.4) | +0.0 |
| shared addresses | normal | +43.0 (+33.4 to +52.7) | +3.2 (-1.7 to +8.0) | +16.4 (+5.2 to +27.6) | +0.0 |
| shared addresses | low-and-slow | +58.0 (+48.9 to +67.1) | -1.8 (-4.6 to +1.1) | -0.9 (-4.0 to +2.3) | +0.4 (-0.3 to +1.1) |
| crowded | fast | +35.2 (+31.5 to +38.8) | +1.6 (-0.3 to +3.5) | +21.4 (+19.3 to +23.5) | +0.0 (-0.1 to +0.1) |
| crowded | normal | +36.6 (+32.3 to +40.9) | +5.5 (+3.3 to +7.7) | +15.0 (+14.2 to +15.7) | +0.0 |
| crowded | low-and-slow | +51.6 (+46.1 to +57.1) | +1.2 (-3.3 to +5.7) | -0.4 (-2.3 to +1.4) | +0.0 |
| C7 | fast | +21.1 (+18.2 to +24.1) | -6.4 (-9.4 to -3.5) | +0.0 | +0.0 |
| C7 | normal | +21.1 (+18.2 to +24.1) | -6.4 (-9.4 to -3.5) | +0.0 | +0.0 |

## Per campaign, full engine (normal load and C7)

"Alerts in the best incident" and "stages shown" say how complete the best incident of an attack is. Times are hours of simulated time after the attack began.

| Campaign | Speed | Alerts | Incidents (before) | Incidents (now) | Alerts in the best incident | Detected tactics | Stages shown | First incident | Shown as a chain |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| C1 | fast | 15.5 | 15.5 | 1.0 | 100% | 4.4 | 100% | 0.00 h (10/10) | 0.02 h (10/10) |
| C1 | normal | 7.1 | 7.1 | 1.0 | 100% | 3.1 | 100% | 0.00 h (10/10) | 1.16 h (10/10) |
| C1 | low-and-slow | 7.0 | 7.0 | 1.0 | 100% | 3.0 | 100% | 0.00 h (10/10) | 36.00 h (10/10) |
| C3 | fast | 63.1 | 63.1 | 6.7 | 43% | 1.7 | 70% | 0.03 h (10/10) | 0.13 h (7/10) |
| C3 | normal | 48.1 | 48.1 | 6.3 | 42% | 1.2 | 95% | 0.73 h (10/10) | 4.00 h (2/10) |
| C3 | low-and-slow | 14.0 | 14.0 | 3.8 | 56% | 1.0 | 100% | 21.79 h (10/10) | never |
| C5 | fast | 1.0 | 1.0 | 1.0 | 100% | 1.0 | 100% | 0.33 h (10/10) | never |
| C5 | normal | 1.0 | 1.0 | 1.0 | 100% | 1.0 | 100% | 8.00 h (6/6) | never |
| C6 | fast | 27.7 | 27.7 | 1.0 | 100% | 1.0 | 100% | 0.05 h (10/10) | 0.08 h (7/10) |
| C6 | normal | 27.7 | 27.7 | 1.0 | 100% | 1.0 | 100% | 1.12 h (10/10) | 1.94 h (7/10) |
| C6 | low-and-slow | 27.6 | 27.6 | 1.0 | 100% | 1.0 | 100% | 33.77 h (10/10) | 68.35 h (5/10) |
| C7 | fast | 14.0 | 14.0 | 1.9 | 61% | 1.0 | 100% | 0.33 h (10/10) | never |
| C7 | normal | 14.0 | 14.0 | 1.9 | 61% | 1.0 | 100% | 7.86 h (10/10) | never |
| S1 | fast | 4.0 | 4.0 | 1.0 | 100% | 1.0 | 100% | 0.01 h (10/10) | never |
| S2 | fast | 3.0 | 3.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S2 | normal | 3.0 | 3.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S2 | low-and-slow | 3.0 | 3.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S3 | fast | 1.0 | 1.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | 0.00 h (6/10) |
| S3 | normal | 1.0 | 1.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | 0.00 h (6/10) |
| S3 | low-and-slow | 1.0 | 1.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | 0.00 h (3/10) |
| S4 | fast | 6.0 | 6.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S4 | normal | 6.0 | 6.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S4 | low-and-slow | 6.0 | 6.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S5 | fast | 3.0 | 3.0 | 1.0 | 100% | 2.0 | 100% | 0.00 h (10/10) | 0.00 h (10/10) |
| S5 | normal | 3.0 | 3.0 | 1.0 | 100% | 2.0 | 100% | 0.00 h (10/10) | 0.00 h (10/10) |
| S5 | low-and-slow | 3.0 | 3.0 | 1.0 | 100% | 2.0 | 100% | 0.00 h (10/10) | 0.00 h (10/10) |
