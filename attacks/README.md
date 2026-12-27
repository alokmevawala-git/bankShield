# Live attacks (P2b)

> Real HTTP attacks against the **demo bank**, for the isolated lab VM. Run them only there, never against anything else.

These scripts drive real requests at the demo bank (`demobank/`). The bank reports each request to BankShield, which
is where detection happens. Every attacker request is written down as **ground truth** so the live run can be compared
with the event-level lab (step 2b.8).

## Run (inside the VM, both services up, bank in vulnerable mode)
```bash
python -m attacks.run --campaigns all
python -m attacks.run --campaigns C1 C3 --target http://127.0.0.1:8100
```
Output: `attacks/out/<run_id>/` with `labels.jsonl` (one row per request), `summary.json` and `manifest.json`.

## Safety
- The target must be a **loopback or private** address **and** must identify itself as the demo bank at `/health`
  (`service: demobank`, `warning: ...vulnerable...`). Anything else is refused (`UnsafeTarget`), so these scripts
  cannot be pointed at a real site.
- On a loopback target the attacker uses several loopback source addresses (`127.0.0.2`-`.4`) so per-IP rules behave
  realistically; on a VM target it uses the machine's own address.
- The scripts only send HTTP. They run no shell commands and touch no files.

## Campaigns
| ID | Attack | Real demo bank effect |
|---|---|---|
| C1 | Account takeover | recon probes, credential stuffing, login, admin probe (403), account drained |
| C2 *(held out)* | Web exploitation | scanner probes, SQL injection, path traversal (fake files); command injection is an attempt only (no such endpoint) |
| C3 | Password spraying | a few common passwords across 40 users, rotated over source IPs |
| C4 *(held out)* | Structuring | several transfers just under 10,000 into the mule account |
| C5 | Impossible travel | one user logs in from two source IPs, then transfers (the P3 rule uses made-up locations) |
| C6 | Insider bulk access | admin reads 30 accounts, then pulls the user list (no bulk-export endpoint) |

**C2 and C4 are held out** (lab decision): run them for the comparison, never tune detection on their results.

## Limitations
- The demo bank has no command-injection or bulk-export endpoint, so those steps are attempts, recorded with a note.
- `results/live_vs_event.md` is from before P3. `results/live_p7.md` has the finished rules, but only C1, C3, C5 and C6: the held-out C2 and
  C4 are used up, so the structuring rule was not tried live.
- Ground truth says what the attacker did, never whether BankShield caught it.
