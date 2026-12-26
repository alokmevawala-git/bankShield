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
| fast | one incident per alert (before P4) | 141.0 | 141.0 | 1.0 | 100.0% | 100.0% | 18.0% (14.8 to 21.3) | 30.3% (25.7 to 35.0) | 0.0 |
| fast | same source IP | 141.0 | 17.5 | 8.1 | 89.6% (86.1 to 93.1) | 100.0% | 63.1% (61.0 to 65.2) | 73.9% (73.3 to 74.4) | 0.0 |
| fast | all entities, no weak or strong evidence | 141.0 | 5.6 | 25.2 | 57.0% (51.0 to 62.9) | 73.1% (66.3 to 79.8) | 95.7% (90.8 to 100.0) | 70.8% (67.5 to 74.1) | 1.3 |
| fast | without tactic order | 141.0 | 13.8 | 10.2 | 78.9% (73.9 to 83.9) | 98.0% (94.9 to 100.0) | 68.2% (65.0 to 71.5) | 73.0% (70.0 to 76.1) | 0.2 |
| fast | full engine | 141.0 | 13.8 | 10.2 | 78.9% (73.9 to 83.9) | 98.0% (94.9 to 100.0) | 68.2% (65.0 to 71.5) | 73.0% (70.0 to 76.1) | 0.2 |
| normal | one incident per alert (before P4) | 106.1 | 106.1 | 1.0 | 100.0% | 100.0% | 16.0% (12.6 to 19.4) | 27.4% (22.2 to 32.5) | 0.0 |
| normal | same source IP | 106.1 | 15.3 | 6.9 | 92.0% (88.3 to 95.7) | 100.0% | 61.6% (59.9 to 63.4) | 73.7% (73.3 to 74.0) | 0.0 |
| normal | all entities, no weak or strong evidence | 106.1 | 5.1 | 20.8 | 66.2% (61.3 to 71.2) | 80.7% (75.9 to 85.5) | 94.7% (89.6 to 99.8) | 77.5% (74.7 to 80.2) | 1.2 |
| normal | without tactic order | 106.1 | 12.1 | 8.8 | 84.1% (78.6 to 89.7) | 100.0% | 68.4% (62.6 to 74.2) | 75.3% (70.2 to 80.4) | 0.0 |
| normal | full engine | 106.1 | 12.1 | 8.8 | 84.1% (78.6 to 89.7) | 100.0% | 68.4% (62.6 to 74.2) | 75.3% (70.2 to 80.4) | 0.0 |
| low-and-slow | one incident per alert (before P4) | 63.6 | 63.6 | 1.0 | 100.0% | 100.0% | 14.1% (12.2 to 16.1) | 24.7% (21.8 to 27.6) | 0.0 |
| low-and-slow | same source IP | 63.6 | 10.3 | 6.2 | 97.4% (95.1 to 99.7) | 100.0% | 86.4% (83.3 to 89.6) | 91.5% (89.5 to 93.5) | 0.0 |
| low-and-slow | all entities, no weak or strong evidence | 63.6 | 7.7 | 8.3 | 89.3% (84.2 to 94.3) | 97.7% (94.3 to 100.0) | 92.0% (89.3 to 94.8) | 90.5% (87.4 to 93.6) | 0.2 |
| low-and-slow | without tactic order | 63.6 | 8.8 | 7.2 | 91.4% (87.9 to 95.0) | 100.0% | 88.1% (83.8 to 92.4) | 89.5% (87.0 to 92.1) | 0.0 |
| low-and-slow | full engine | 63.6 | 8.8 | 7.2 | 91.4% (87.9 to 95.0) | 100.0% | 88.1% (83.8 to 92.4) | 89.5% (87.0 to 92.1) | 0.0 |

## shared addresses

| Speed | Method | Alerts | Incidents | Alerts per incident | BCubed precision | Precision, attack alerts only | BCubed recall | F1 | Incidents mixing attacks, per run |
|---|---|---:|---:|---:|---|---|---|---|---:|
| fast | one incident per alert (before P4) | 139.9 | 139.9 | 1.0 | 100.0% | 100.0% | 17.3% (14.2 to 20.5) | 29.3% (24.8 to 33.9) | 0.0 |
| fast | same source IP | 139.9 | 10.6 | 13.2 | 68.4% (63.3 to 73.6) | 82.0% (77.5 to 86.6) | 62.8% (60.8 to 64.8) | 65.2% (63.6 to 66.8) | 1.8 |
| fast | all entities, no weak or strong evidence | 139.9 | 1.8 | 77.7 | 33.1% (26.6 to 39.7) | 42.9% (33.7 to 52.1) | 98.4% (96.5 to 100.0) | 48.8% (42.2 to 55.5) | 1.1 |
| fast | without tactic order | 139.9 | 18.5 | 7.6 | 77.2% (71.3 to 83.1) | 95.3% (90.2 to 100.0) | 62.1% (58.8 to 65.5) | 68.7% (64.9 to 72.5) | 0.5 |
| fast | full engine | 139.9 | 18.5 | 7.6 | 77.2% (71.3 to 83.1) | 95.3% (90.2 to 100.0) | 62.1% (58.8 to 65.5) | 68.7% (64.9 to 72.5) | 0.5 |
| normal | one incident per alert (before P4) | 104.8 | 104.8 | 1.0 | 100.0% | 100.0% | 15.1% (11.7 to 18.5) | 25.9% (20.6 to 31.2) | 0.0 |
| normal | same source IP | 104.8 | 10.5 | 10.0 | 75.2% (70.5 to 79.8) | 85.6% (81.7 to 89.5) | 61.1% (59.4 to 62.9) | 67.2% (65.8 to 68.6) | 1.2 |
| normal | all entities, no weak or strong evidence | 104.8 | 2.2 | 47.6 | 40.3% (30.7 to 49.9) | 48.8% (35.7 to 62.0) | 95.1% (91.0 to 99.2) | 55.3% (46.5 to 64.2) | 1.0 |
| normal | without tactic order | 104.8 | 17.1 | 6.1 | 83.6% (77.8 to 89.4) | 98.7% (97.3 to 100.0) | 61.1% (55.6 to 66.5) | 70.4% (65.2 to 75.7) | 0.3 |
| normal | full engine | 104.8 | 17.1 | 6.1 | 83.6% (77.8 to 89.4) | 98.7% (97.3 to 100.0) | 61.1% (55.6 to 66.5) | 70.4% (65.2 to 75.7) | 0.3 |
| low-and-slow | one incident per alert (before P4) | 63.6 | 63.6 | 1.0 | 100.0% | 100.0% | 14.1% (12.2 to 16.1) | 24.7% (21.8 to 27.6) | 0.0 |
| low-and-slow | same source IP | 63.6 | 9.1 | 7.0 | 88.8% (78.6 to 98.9) | 92.9% (84.1 to 100.0) | 86.4% (83.3 to 89.6) | 86.9% (81.0 to 92.7) | 0.5 |
| low-and-slow | all entities, no weak or strong evidence | 63.6 | 7.0 | 9.1 | 83.0% (71.9 to 94.1) | 90.4% (79.7 to 100.0) | 92.0% (89.3 to 94.8) | 86.6% (79.3 to 93.9) | 0.6 |
| low-and-slow | without tactic order | 63.6 | 8.1 | 7.9 | 84.6% (74.4 to 94.8) | 92.0% (82.8 to 100.0) | 87.8% (83.3 to 92.3) | 85.4% (79.2 to 91.6) | 0.5 |
| low-and-slow | full engine | 63.6 | 8.2 | 7.8 | 85.2% (75.1 to 95.2) | 92.7% (83.2 to 100.0) | 87.8% (83.3 to 92.3) | 85.7% (79.6 to 91.8) | 0.4 |

## crowded

| Speed | Method | Alerts | Incidents | Alerts per incident | BCubed precision | Precision, attack alerts only | BCubed recall | F1 | Incidents mixing attacks, per run |
|---|---|---:|---:|---:|---|---|---|---|---:|
| fast | one incident per alert (before P4) | 299.2 | 299.2 | 1.0 | 100.0% | 100.0% | 20.2% (18.4 to 21.9) | 33.5% (31.0 to 36.0) | 0.0 |
| fast | same source IP | 299.2 | 36.3 | 8.2 | 87.1% (85.2 to 88.9) | 100.0% | 55.2% (54.1 to 56.3) | 67.5% (67.0 to 68.0) | 0.0 |
| fast | all entities, no weak or strong evidence | 299.2 | 6.5 | 46.0 | 32.1% (30.5 to 33.7) | 47.4% (46.7 to 48.1) | 99.9% (99.6 to 100.0) | 48.5% (46.8 to 50.3) | 1.0 |
| fast | without tactic order | 299.2 | 16.6 | 18.0 | 55.4% (53.4 to 57.4) | 75.3% (72.5 to 78.0) | 94.7% (91.6 to 97.7) | 69.8% (68.0 to 71.7) | 1.4 |
| fast | full engine | 299.2 | 16.7 | 17.9 | 55.5% (53.4 to 57.5) | 75.3% (72.5 to 78.0) | 94.7% (91.6 to 97.7) | 69.9% (68.0 to 71.8) | 1.4 |
| normal | one incident per alert (before P4) | 228.2 | 228.2 | 1.0 | 100.0% | 100.0% | 19.9% (17.9 to 21.9) | 33.1% (30.4 to 35.8) | 0.0 |
| normal | same source IP | 228.2 | 30.4 | 7.5 | 87.0% (85.1 to 88.9) | 100.0% | 51.7% (50.3 to 53.1) | 64.8% (64.2 to 65.4) | 0.0 |
| normal | all entities, no weak or strong evidence | 228.2 | 6.5 | 35.1 | 39.4% (37.2 to 41.6) | 56.4% (55.9 to 57.0) | 99.8% (99.5 to 100.0) | 56.4% (54.1 to 58.7) | 1.0 |
| normal | without tactic order | 228.2 | 14.7 | 15.5 | 57.5% (55.9 to 59.1) | 77.4% (76.0 to 78.8) | 94.0% (90.9 to 97.2) | 71.3% (69.5 to 73.1) | 1.1 |
| normal | full engine | 228.2 | 14.7 | 15.5 | 57.5% (55.9 to 59.1) | 77.4% (76.0 to 78.8) | 94.0% (90.9 to 97.2) | 71.3% (69.5 to 73.1) | 1.1 |
| low-and-slow | one incident per alert (before P4) | 130.4 | 130.4 | 1.0 | 100.0% | 100.0% | 14.4% (13.3 to 15.4) | 25.1% (23.5 to 26.7) | 0.0 |
| low-and-slow | same source IP | 130.4 | 21.1 | 6.2 | 96.3% (95.0 to 97.6) | 100.0% | 64.4% (62.0 to 66.8) | 77.1% (75.5 to 78.7) | 0.0 |
| low-and-slow | all entities, no weak or strong evidence | 130.4 | 15.3 | 8.5 | 85.7% (82.8 to 88.6) | 96.1% (93.3 to 98.9) | 72.6% (65.3 to 80.0) | 78.4% (73.3 to 83.5) | 0.7 |
| low-and-slow | without tactic order | 130.4 | 17.9 | 7.3 | 89.4% (87.6 to 91.1) | 100.0% | 69.2% (62.1 to 76.3) | 77.7% (73.4 to 82.1) | 0.0 |
| low-and-slow | full engine | 130.4 | 17.9 | 7.3 | 89.4% (87.6 to 91.1) | 100.0% | 69.2% (62.1 to 76.3) | 77.7% (73.4 to 82.1) | 0.0 |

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
| normal load | fast | +42.7 (+35.6 to +49.8) | -0.8 (-4.1 to +2.4) | +2.3 (-1.6 to +6.1) | +0.0 |
| normal load | normal | +47.9 (+38.4 to +57.5) | +1.6 (-3.4 to +6.7) | -2.2 (-6.3 to +1.9) | +0.0 |
| normal load | low-and-slow | +64.9 (+60.2 to +69.5) | -2.0 (-3.9 to +0.0) | -0.9 (-3.9 to +2.0) | +0.0 |
| shared addresses | fast | +39.4 (+32.2 to +46.6) | +3.5 (-0.4 to +7.5) | +19.9 (+10.7 to +29.1) | +0.0 |
| shared addresses | normal | +44.5 (+34.6 to +54.4) | +3.2 (-1.8 to +8.2) | +15.1 (+4.0 to +26.2) | +0.0 |
| shared addresses | low-and-slow | +61.0 (+52.8 to +69.2) | -1.2 (-3.9 to +1.6) | -0.9 (-4.1 to +2.3) | +0.3 (-0.4 to +1.0) |
| crowded | fast | +36.4 (+32.6 to +40.1) | +2.3 (+0.4 to +4.3) | +21.3 (+19.2 to +23.4) | +0.0 (-0.1 to +0.1) |
| crowded | normal | +38.2 (+33.7 to +42.7) | +6.5 (+4.2 to +8.8) | +14.9 (+14.2 to +15.6) | +0.0 |
| crowded | low-and-slow | +52.6 (+47.5 to +57.7) | +0.6 (-3.8 to +5.0) | -0.7 (-2.5 to +1.1) | +0.0 |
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
| C6 | fast | 27.7 | 27.7 | 1.0 | 100% | 1.0 | 100% | 0.05 h (10/10) | never |
| C6 | normal | 27.7 | 27.7 | 1.0 | 100% | 1.0 | 100% | 1.12 h (10/10) | never |
| C6 | low-and-slow | 27.6 | 27.6 | 1.0 | 100% | 1.0 | 100% | 33.77 h (10/10) | never |
| C7 | fast | 14.0 | 14.0 | 1.9 | 61% | 1.0 | 100% | 0.33 h (10/10) | never |
| C7 | normal | 14.0 | 14.0 | 1.9 | 61% | 1.0 | 100% | 7.86 h (10/10) | never |
| S1 | fast | 4.0 | 4.0 | 1.0 | 100% | 1.0 | 100% | 0.01 h (10/10) | never |
| S2 | fast | 3.0 | 3.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S2 | normal | 3.0 | 3.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S2 | low-and-slow | 3.0 | 3.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S4 | fast | 6.0 | 6.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S4 | normal | 6.0 | 6.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S4 | low-and-slow | 6.0 | 6.0 | 1.0 | 100% | 1.0 | 100% | 0.00 h (10/10) | never |
| S5 | fast | 3.0 | 3.0 | 1.0 | 100% | 2.0 | 100% | 0.00 h (10/10) | 0.00 h (10/10) |
| S5 | normal | 3.0 | 3.0 | 1.0 | 100% | 2.0 | 100% | 0.00 h (10/10) | 0.00 h (10/10) |
| S5 | low-and-slow | 3.0 | 3.0 | 1.0 | 100% | 2.0 | 100% | 0.00 h (10/10) | 0.00 h (10/10) |
