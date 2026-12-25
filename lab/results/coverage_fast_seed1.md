### Detection coverage by campaign step (speed: fast)

| Campaign | Step | Tactic | Events | Detected | Rules that fired |
|---|---|---|---:|---:|---|
| C1 | credential_stuffing | credential-access | 12 | 8 | BRUTE_FORCE_SUSPECTED x8 |
| C1 | large_transfer | impact | 1 | 1 | TRANSACTION_ANOMALY_HIGH_VALUE x1 |
| C1 | privilege_abuse | privilege-escalation | 2 | 2 | PRIVILEGED_ACCESS_ABUSE x2 |
| C1 | recon | reconnaissance | 4 | 4 | NETWORK_RECON_SCANNER x4 |
| C1 | successful_login | initial-access | 1 | 0 | **none (missed)** |
| C2 | command_injection | execution | 3 | 3 | COMMAND_INJECTION_EXPLOIT x3, PATH_TRAVERSAL_INDICATOR x1 |
| C2 | path_traversal | collection | 3 | 3 | PATH_TRAVERSAL_INDICATOR x3 |
| C2 | scanning | reconnaissance | 5 | 5 | SQL_INJECTION_INDICATOR x5, NETWORK_RECON_SCANNER x5 |
| C2 | sqli | initial-access | 6 | 6 | SQL_INJECTION_INDICATOR x6 |
| C3 | spray | credential-access | 80 | 10 | BRUTE_FORCE_SUSPECTED x10 |
| C3 | spray_success | initial-access | 1 | 0 | **none (missed)** |
| C4 | structured_transfers | impact | 24 | 0 | **none (missed)** |
| C5 | home_login | initial-access | 1 | 0 | **none (missed)** |
| C5 | remote_login | initial-access | 1 | 0 | **none (missed)** |
| C5 | transfer | impact | 2 | 0 | **none (missed)** |
| C6 | bulk_access | collection | 30 | 0 | **none (missed)** |
| C6 | export | exfiltration | 1 | 0 | **none (missed)** |
| C6 | off_hours_login | initial-access | 1 | 0 | **none (missed)** |
| S1 | brute_force | credential-access | 8 | 4 | BRUTE_FORCE_SUSPECTED x4 |
| S2 | sqli | initial-access | 3 | 3 | SQL_INJECTION_INDICATOR x3 |
| S3 | privilege_abuse | privilege-escalation | 1 | 0 | **none (missed)** |
| S4 | txn_burst | impact | 6 | 6 | TRANSACTION_ANOMALY_HIGH_VALUE x6 |
| S5 | rce | execution | 2 | 2 | COMMAND_INJECTION_EXPLOIT x2, PATH_TRAVERSAL_INDICATOR x1 |

Benign events: 990, flagged: 25 (2.5%); hard negatives flagged: 25/90. Rules on benign: {'SQL_INJECTION_INDICATOR': 23, 'COMMAND_INJECTION_EXPLOIT': 2}
