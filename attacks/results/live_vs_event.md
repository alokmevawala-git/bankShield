# Live vs event-level detection (step 2b.8)

Live red-team campaigns driven over **real HTTP sockets** against the deliberately vulnerable demo bank, inside the isolated Ubuntu VM. Each request became one BankShield security event through the real ingestion endpoint and detection rules; the rows below join BankShield's detections back to the attacker's ground-truth steps and set them beside the offline event-level baseline (`lab/results/multiseed_baseline.json`, speed *fast*).

- **This is a live attack on a demo application, not the event-level lab.** The demo bank is the only target; it runs **vulnerable** (`DEMOBANK_HARDENED=false`).
- One live run per campaign on a freshly reset database, so every event is attacker traffic. The live run carries **no benign stream**, so it measures detection coverage only, not the false-positive rate (see the baseline for that).
- Live rates are a single run (no confidence interval). "Events detected" denominators differ between the two columns — live counts the bank's own events, the baseline counts generated events — so read the comparison as *do the same rules fire and the same steps get caught*, not as equal percentages.

| Campaign | Held out | Live steps detected | Live events detected | Live any detection | Event-lab steps (fast) | Event-lab events (fast) | Rules fired live |
|---|:---:|---:|---:|:---:|---:|---:|---|
| C1 |  | 3/6 (50%) | 56% | yes | 80% | 75% | BRUTE_FORCE_SUSPECTED, NETWORK_RECON_SCANNER, PRIVILEGED_ACCESS_ABUSE |
| C2 | yes | 4/5 (80%) | 88% | yes | 100% | 100% | COMMAND_INJECTION_EXPLOIT, NETWORK_RECON_SCANNER, PATH_TRAVERSAL_INDICATOR, SQL_INJECTION_INDICATOR |
| C3 |  | 1/2 (50%) | 60% | yes | 50% | 21% | BRUTE_FORCE_SUSPECTED |
| C4 | yes | 0/3 (0%) | 0% | **no** | 0% | 0% | **none** |
| C5 |  | 0/4 (0%) | 0% | **no** | 0% | 0% | **none** |
| C6 |  | 0/3 (0%) | 0% | **no** | 0% | 0% | **none** |

## Per-campaign steps

### C1
16 requests, 16 events, 9 detections, 9 incidents, max risk 86.

| Step | Tactic | Requests | Events | Detected | Rules |
|---|---|---:|---:|---:|---|
| credential_stuffing | credential-access | 8 | 8 | 4 | BRUTE_FORCE_SUSPECTED×4 |
| enumerate | discovery | 1 | 1 | 0 | **none (missed)** |
| large_transfer | impact | 1 | 1 | 0 | **none (missed)** |
| privilege_abuse | privilege-escalation | 1 | 1 | 1 | PRIVILEGED_ACCESS_ABUSE×1 |
| recon | reconnaissance | 4 | 4 | 4 | NETWORK_RECON_SCANNER×4 |
| successful_login | initial-access | 1 | 1 | 0 | **none (missed)** |

### C2 (held out)
16 requests, 16 events, 20 detections, 20 incidents, max risk 79.

| Step | Tactic | Requests | Events | Detected | Rules |
|---|---|---:|---:|---:|---|
| command_injection | execution | 3 | 3 | 3 | COMMAND_INJECTION_EXPLOIT×3, PATH_TRAVERSAL_INDICATOR×1 |
| foothold | initial-access | 1 | 1 | 0 | **none (missed)** |
| path_traversal | collection | 3 | 3 | 2 | PATH_TRAVERSAL_INDICATOR×2 |
| scanning | reconnaissance | 5 | 5 | 5 | SQL_INJECTION_INDICATOR×5, NETWORK_RECON_SCANNER×5 |
| sqli | initial-access | 4 | 4 | 4 | SQL_INJECTION_INDICATOR×4 |

### C3
81 requests, 81 events, 49 detections, 49 incidents, max risk 79.

| Step | Tactic | Requests | Events | Detected | Rules |
|---|---|---:|---:|---:|---|
| spray | credential-access | 80 | 80 | 49 | BRUTE_FORCE_SUSPECTED×49 |
| spray_success | initial-access | 1 | 1 | 0 | **none (missed)** |

### C4 (held out)
22 requests, 22 events, 0 detections, 0 incidents.

| Step | Tactic | Requests | Events | Detected | Rules |
|---|---|---:|---:|---:|---|
| enumerate | discovery | 8 | 8 | 0 | **none (missed)** |
| login | initial-access | 8 | 8 | 0 | **none (missed)** |
| structured_transfers | impact | 6 | 6 | 0 | **none (missed)** |

### C5
4 requests, 4 events, 0 detections, 0 incidents.

| Step | Tactic | Requests | Events | Detected | Rules |
|---|---|---:|---:|---:|---|
| enumerate | discovery | 1 | 1 | 0 | **none (missed)** |
| home_login | initial-access | 1 | 1 | 0 | **none (missed)** |
| remote_login | initial-access | 1 | 1 | 0 | **none (missed)** |
| transfer | impact | 1 | 1 | 0 | **none (missed)** |

### C6
32 requests, 32 events, 0 detections, 0 incidents.

| Step | Tactic | Requests | Events | Detected | Rules |
|---|---|---:|---:|---:|---|
| bulk_access | collection | 30 | 30 | 0 | **none (missed)** |
| export | exfiltration | 1 | 1 | 0 | **none (missed)** |
| off_hours_login | initial-access | 1 | 1 | 0 | **none (missed)** |

