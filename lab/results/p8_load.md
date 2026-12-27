# Load test (P8.5)

2026-12-27, Windows 11, 12 logical processors (Intel64 Family 6 Model 151 Stepping 2, GenuineIntel), Python 3.12.10, PostgreSQL with its default settings, one BankShield process.

- Sender, BankShield and PostgreSQL ran on this one computer and share its processors. A separate database server or a slower disk gives other numbers.
- Each event is stored, checked by all rules, grouped, scored and answered before the sender gets its reply. The audit log is chained and signed. The limit of events per second was switched off.
- *Lab mix*: development campaigns with ordinary traffic, about one attack event in six. That is far more alerts than a bank would have, so it is a hard case. 1,500 events per run, on a new database.
- With several senders, events can arrive slightly out of order. This test is about speed and does not measure detection.
- Median of 3 runs, and the lowest and highest run for the throughput. Latency is what a sender waits.

## Sending events

| Traffic | Block check | Senders | Events per second | Median ms | p95 ms | p99 ms | Alerts per run |
|---|---|---:|---|---:|---:|---:|---:|
| lab mix | on, empty list | 1 | 41 (41 to 41) | 14.8 | 78.3 | 99.9 | 164 |
| lab mix | on, empty list | 4 | 58 (58 to 58) | 46.6 | 209.7 | 272.0 | 164 |
| lab mix | on, empty list | 16 | 56 (55 to 56) | 209.9 | 911.7 | 1204.1 | 164 |
| lab mix | on, 10,000 addresses | 1 | 41 (41 to 41) | 14.8 | 79.0 | 102.6 | 164 |
| lab mix | on, 10,000 addresses | 4 | 58 (57 to 58) | 47.0 | 214.9 | 269.7 | 164 |
| lab mix | on, 10,000 addresses | 16 | 55 (54 to 56) | 211.9 | 910.0 | 1178.5 | 164 |
| lab mix | off | 1 | 42 (42 to 43) | 14.1 | 77.5 | 100.1 | 164 |
| lab mix | off | 4 | 62 (62 to 62) | 43.7 | 202.0 | 254.0 | 164 |
| lab mix | off | 16 | 59 (57 to 59) | 200.6 | 826.5 | 1110.8 | 164 |
| ordinary only | on, empty list | 1 | 61 (61 to 62) | 14.4 | 29.1 | 34.7 | 1 |
| ordinary only | on, empty list | 4 | 84 (82 to 85) | 44.3 | 80.1 | 94.3 | 1 |
| ordinary only | on, empty list | 16 | 76 (75 to 78) | 204.2 | 286.4 | 359.5 | 1 |

## Cost of the block check

A request without a login does almost nothing else, so the difference between the rows is the check. One sender.

| Request | Block check | Requests per second | Median ms | p95 ms |
|---|---|---:|---:|---:|
| no login (401) | on, empty list | 401 | 2.42 | 2.92 |
| no login (401) | on, 10,000 addresses | 409 | 2.35 | 2.88 |
| blocked address (403) | on, 10,000 addresses | 971 | 1.00 | 1.11 |
| no login (401) | off | 568 | 1.71 | 2.00 |

## Does it get slower as the database fills?

One run, 4 senders, lab mix, block check on.

| Events already stored | Events per second | p95 ms |
|---:|---:|---:|
| 0 | 56 | 216.8 |
| 2,000 | 52 | 230.1 |
| 4,000 | 56 | 212.3 |
| 6,000 | 56 | 205.1 |
| 8,000 | 52 | 229.3 |
| 10,000 | 59 | 197.1 |

The audit log was checked after this run: intact.
