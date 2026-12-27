# Live attacks in the VM with the finished rules (P7 check, 2026-12-28)

Four campaigns over real HTTP requests against the vulnerable demo bank, in the isolated Ubuntu 24.04 VM (internet link cut, host-only network). One fresh database per campaign, commit `cf68614`. The runs from before P3 are in `live_vs_event.md`.

- **A live attack on a demo application, by the author of the rules.** There is no ordinary traffic in these runs, so they say nothing about false alarms.
- **C2 and C4 were not run.** They are held out and their final run (P8.6) is used up.
- One counted run per setting, so no confidence interval. An earlier pass gave the same steps, events and alerts.

| Campaign | Steps found before P3 | Steps found now | Alerts now | Incidents before P3 | Incidents now | Rules that fired now |
|---|---:|---:|---:|---:|---:|---|
| C1 account takeover | 3/6 | 3/6 | 9 | 9 | 1 | brute force, recon scanner, privileged access |
| C3 password spraying | 1/2 | 1/2 | 97 | 49 | 1 | brute force, password spraying |
| C5 impossible travel | 0/4 | 1/4 | 1 | 0 | 1 | impossible travel |
| C6 insider bulk access | 0/3 | 2/3 | 2 | 0 | 1 | insider bulk access |

- Versions 1 and 2 of the correlation rules gave the same numbers here. These short attacks do not separate them.
- C1 still misses the large transfer, the first look around and the successful login. The other alerts of the same attack show it.
- **All four attacks right after each other, without a reset (version 2):** C5 and C6 stay apart, C1 and C3 become one incident, because they come from the same three addresses within seconds. C5 gave two incidents there.

## With the bank's block list (`DEMOBANK_BLOCKLIST=true`)

| Campaign | Requests | Refused by the block list | Successful requests without / with it |
|---|---:|---:|---:|
| C1 | 16 | 0 | 3 / 3 |
| C3 | 81 | 28 | 21 / 12 |

It slows the password spraying down, but does not stop it. C1 is over before the first block takes effect. C5 and C6 gave the same results with and without it.

`python -m attacks.correlate` counted merged incidents too until this check (I43); the numbers above are without them.
