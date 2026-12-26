# Thresholds of the structuring and insider rules

Share of the targeted step's events detected by one signal alone: mean over 10 seeds (95% t interval).

- Event-level lab only, development campaigns C7 and C6. The author wrote both the campaigns and the rules.
- The first events of an attack are always missed, because each signal needs several events before it can fire.
- `school-fees` has the same shape as mule fan-in on purpose. `analyst-work` is the same account that the insider misuses.

## Structuring (C7, split_transfers)

| Setting | fast | normal | low-and-slow | Benign events flagged, all speeds |
|---|---|---|---|---|
| from 5,000, 3 transfers, 24 h | 76.2% (73.4% to 79.1%) | 76.2% (73.4% to 79.1%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 5,000, 3 transfers, 168 h | 76.2% (73.4% to 79.1%) | 76.2% (73.4% to 79.1%) | 2.5% (0.0% to 8.2%) | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 5,000, 5 transfers, 24 h | 51.2% (48.4% to 54.1%) | 51.2% (48.4% to 54.1%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 5,000, 5 transfers, 168 h | 51.2% (48.4% to 54.1%) | 51.2% (48.4% to 54.1%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 8,000, 3 transfers, 24 h | 75.0% | 75.0% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 8,000, 3 transfers, 168 h | 75.0% | 75.0% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 8,000, 5 transfers, 24 h | 50.0% | 50.0% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 8,000, 5 transfers, 168 h | 50.0% | 50.0% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 9,000, 3 transfers, 24 h | 35.0% (24.0% to 46.0%) | 33.8% (21.1% to 46.4%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 9,000, 3 transfers, 168 h | 35.0% (24.0% to 46.0%) | 35.0% (24.0% to 46.0%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 9,000, 5 transfers, 24 h | 11.2% (1.4% to 21.1%) | 8.8% (0.0% to 19.1%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |
| from 9,000, 5 transfers, 168 h | 11.2% (1.4% to 21.1%) | 11.2% (1.4% to 21.1%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 0/240, utility-bill 0/720 |

## Mule fan-in (C7, mule_fan_in)

| Setting | fast | normal | low-and-slow | Benign events flagged, all speeds |
|---|---|---|---|---|
| 3 senders, 24 h | 80.8% (76.8% to 84.9%) | 80.8% (76.8% to 84.9%) | 0.0% | benign 0/733, large-purchase 0/60, school-fees 100/240, utility-bill 0/720 |
| 3 senders, 168 h | 80.8% (76.8% to 84.9%) | 80.8% (76.8% to 84.9%) | 55.8% (43.6% to 68.1%) | benign 0/733, large-purchase 0/60, school-fees 117/240, utility-bill 0/720 |
| 5 senders, 24 h | 66.7% | 66.7% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 80/240, utility-bill 0/720 |
| 5 senders, 168 h | 66.7% | 66.7% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 80/240, utility-bill 0/720 |
| 8 senders, 24 h | 41.7% | 41.7% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 20/240, utility-bill 0/720 |
| 8 senders, 168 h | 41.7% | 41.7% | 0.0% | benign 0/733, large-purchase 0/60, school-fees 20/240, utility-bill 0/720 |

## Insider: records read (C6, bulk_access)

| Setting | fast | normal | low-and-slow | Benign events flagged, all speeds | The same with the attack removed |
|---|---|---|---|---|---|
| 500 records, 24 h | 98.7% (97.4% to 99.9%) | 98.7% (97.4% to 99.9%) | 98.7% (97.4% to 99.9%) | analyst-work 339/688 | 0/688 |
| 1,000 records, 24 h | 95.3% (94.1% to 96.6%) | 95.3% (94.1% to 96.6%) | 95.3% (94.1% to 96.6%) | analyst-work 336/688 | 0/688 |
| 2,000 records, 24 h | 89.0% (86.7% to 91.3%) | 89.3% (86.9% to 91.8%) | 89.0% (86.7% to 91.3%) | analyst-work 333/688 | 0/688 |
| 5,000 records, 24 h | 71.3% (68.1% to 74.6%) | 71.7% (68.9% to 74.5%) | 21.3% (10.4% to 32.3%) | analyst-work 299/688 | 0/688 |

## Insider: distinct resources, no record count needed (C6, bulk_access)

| Setting | fast | normal | low-and-slow | Benign events flagged, all speeds | The same with the attack removed |
|---|---|---|---|---|---|
| 10 resources, 1 h | 86.3% (79.5% to 93.2%) | 71.7% (68.6% to 74.7%) | 0.0% | analyst-work 191/688 | 132/688 |
| 10 resources, 24 h | 86.3% (79.5% to 93.2%) | 91.0% (84.5% to 97.5%) | 22.0% (7.3% to 36.7%) | analyst-work 344/688 | 245/688 |
| 20 resources, 1 h | 57.3% (46.7% to 67.9%) | 0.0% | 0.0% | analyst-work 154/688 | 29/688 |
| 20 resources, 24 h | 57.3% (46.7% to 67.9%) | 62.3% (53.2% to 71.5%) | 0.0% | analyst-work 296/688 | 58/688 |
| 25 resources, 1 h | 41.3% (31.3% to 51.3%) | 0.0% | 0.0% | analyst-work 150/688 | 10/688 |
| 25 resources, 24 h | 41.7% (31.4% to 52.0%) | 45.0% (37.7% to 52.3%) | 0.0% | analyst-work 289/688 | 16/688 |
| 30 resources, 1 h | 24.7% (14.2% to 35.2%) | 0.0% | 0.0% | analyst-work 139/688 | 0/688 |
| 30 resources, 24 h | 25.3% (14.3% to 36.4%) | 28.0% (20.2% to 35.8%) | 0.0% | analyst-work 275/688 | 5/688 |
| 40 resources, 1 h | 3.3% (0.0% to 9.3%) | 0.0% | 0.0% | analyst-work 91/688 | 0/688 |
| 40 resources, 24 h | 4.0% (0.0% to 10.1%) | 1.7% (0.0% to 5.4%) | 0.0% | analyst-work 202/688 | 0/688 |
