# Risk-based alerting: design (P5)

First written 2026-12-26 before any result was seen; later changes are listed under Results. Settings were chosen on development campaigns only and frozen (`lab/results/risk_tuning.md`).

## Goal
Find slow attacks whose single steps look harmless (RQ2), and block an address only on solid evidence.

## The problem with adding up alerts
In the lab, every alert already scores 60 or more and opens a ticket by itself. The slow attacks that are missed raise **no alert at all**, so adding up alert scores cannot find them. Splunk's risk-based alerting solves this with *risk modifiers*: small amounts of risk that never alert on their own. BankShield does the same.

## Evidence
| Evidence | Points | Counts for |
|---|---:|---|
| Alert | Its risk score (0 to 100) | What the rule is about: user, address or account. Two rules on one event count once |
| Denied access | 30 | User, address |
| Transfer from 8,000 to 9,999 | 30 | User |
| Transfer from 5,000 | 20 | User |
| Login from a new address | 20 | User |
| Failed login | 10 | User, address |
| First transfer of 1,000 or more from a new sender | 10 | Receiving account |

The points are three plain levels (10, 20, 30), not fitted values. An event that raised an alert adds no weak signal.

- Rules about a person or account (such as impossible travel) never count against the address: that could be the real customer's own address.
- An address that 5 or more people logged in from collects no risk, because that would add up strangers.
- Senders to a mule account are not blamed, only the receiving account.

## Score
`score = accumulated + tactic diversity + chain context`
- **Accumulated:** all points of the entity. They fade by half every *half-life* (tuned).
- **Tactic diversity:** 25% more for each further ATT&CK tactic, up to three.
- **Chain context:** 10 points for each further tactic that the incident (P4) shows on *other* entities.

All points fade at the same rate, so one row per entity is enough: no history is read again, and late events give the same result.

## Levels
| Level | Action |
|---|---|
| Ticket | Weak signals opened no alert, so an `ACCUMULATED_RISK` alert is created. It goes through correlation like any other |
| Escalate (twice the ticket limit) | The incident becomes CRITICAL |
| Quarantine | The address is blocked for 2 hours, but only with **alerts from at least two different events**. Weak signals alone never block |

An address that 5 or more people used while logged in within 30 days is not blocked automatically; a person decides. Until 2026-12-27 only logins counted (G41). Names that somebody only typed (failed logins, password resets) never count.

`QUARANTINE_ALLOW_LIST` holds addresses or networks that nobody can block, by hand or automatically.

**Changed behaviour:** before P5, one critical event blocked an address at once. The plan asks for entity-level evidence, so the first event now raises a critical alert and the block comes later. The cost is that the attacker gets at least one more request.

## Machines (option, off by default)
`CORRELATION_MACHINES=true` is meant for alerts of network tools that name their machine (`host` in the metadata). The machine then collects risk too. A rule that already fired 5 times there in 24 hours is routine and adds nothing to any entity, and the same rule again renews its points instead of adding to them. A machine can raise the level of an incident, but is never blocked. Reasons and test: `AIT_ADS_RISK.md`. The bank results do not change.

## API
- `GET /risk/entities`: highest risk now, with the reasons.
- `GET /risk/entities/{kind}/{value}`: one entity with the events behind its score.

## Results (short)
Full tables: `lab/results/risk.md` and `risk_tuning.md`. Event-level lab, development campaigns, seeds 11 to 20.
- **Frozen settings:** half-life 336 h (14 days), ticket at 70, escalate and quarantine at 140.
- **RQ2:** at low-and-slow speed, attacks found rise from 58.3% to 96.9% (mean over four streams; re-run 2026-12-27 after the S3 fix, before it 50.0% to 88.6%). C7 is one campaign that goes from 0 to 10 of 10 runs, and it weighs a quarter of that mean. At normal load alone it is 77.8% to 96.7%.
- **Against a simple count** (5 signals in 30 days): 3.0 points more attacks found (1.6 to 4.3) and fewer false tickets (0.47 against 0.83 per run). A real but small gain: most of the benefit comes from having weak signals at all.
- **Significance (P8.3):** both differences hold after correction, over all streams and speeds: +17.5 points against alerts alone (p 0.006), +3.0 against the count (p 0.008). No single stream shows a clear gain against the count.
- **Held-out campaigns (P8.6), one run:** at low-and-slow speed alerts find 1 of 2 attacks, with accumulated risk 2 of 2, in all 10 runs and without a false ticket. The simple count does as well.
- **Sweep (P8.4), `lab/results/p8_sweep.md`:** at a limit of 60 instead of 70, 99.1% instead of 98.2% would be found, with 0.71 instead of 0.47 false tickets per run. The limit was not changed. The simple count is about as precise as the risk score, or slightly more, as long as it only has to find up to about 55% of the attacks missed by alerts; beyond that the risk score is clearly better.
- **Adaptive attackers (P8.2), `lab/results/p8_adaptive.md`:** an attacker who stays just under every limit lowers what alerts find from 100/100/80% to 62/42/20% (fast, normal, low-and-slow). Accumulated risk brings it back to 86/62/40%. At low-and-slow speed the simple count finds more (52%).
- **Ablation:** without weak signals the whole gain disappears. Tactic diversity adds 3.1 points for 0.2 more false tickets per run. **Chain context adds nothing. Fading adds no detection**; it only lowers false tickets slightly. The alert factors for asset and actor change nothing here; severity and confidence only affect how often an address is blocked.
- **False tickets:** none at normal load, up to 1.8 per run when addresses are shared or customers roam.
- **Wrongful quarantine:** none, except 0.0 to 0.2 per run when attackers and customers share 3 addresses: 2 in 30 runs. Before the G41 change it was 17 in 30 runs (0.5 to 0.7). No other number in the final table changed except the count of quarantines, and no attacker with an address of their own was spared.
- **Sensitive point:** halving the points of the weak signals loses almost the whole gain (99.6% to 80.9% on the tuning seeds). Other weights matter little.

Changes after the first tuning run and before the final seeds were used: weak signals no longer open a second ticket at the escalation level; the quarantine limit may not be below the escalation limit; the 30-day check for shared addresses was added. The chosen half-life and ticket limit stayed the same.

**G41, 2026-12-27.** On the tuning seeds, all 9 wrong blocks came before BankShield had seen 5 logins from the address. In 6 of them 5 or more customers were already active there, with sessions from before the first event. Counting them was compared with lower limits (wrong blocks per run on shared addresses: now 0.60; 5 active people 0.20; 4 people 0.20; 3 people 0.13). The limit stays at 5, because a lower one makes it easier for an attacker with a few accounts to be spared. The final seeds were run once, after this choice, but they had been seen in earlier runs. The remaining wrong blocks come from the empty start of each lab run; a platform that has watched for weeks knows its shared addresses.

## Known limits
- 336 h was the longest half-life compared, so the best value may be longer. Half more changed nothing on the tuning seeds.
- A slow ticket comes late: about 14 days after the start of C5 and 9 days for C7, when money may already be gone.
- A single denied access outside the admin and audit routes is never found. S3 is found since 2026-12-27, by a rule fitted to it.
- Anyone can raise another user's score by failing logins with that name. This can open a ticket, but never blocks anyone.
- The lab has only as many kinds of normal behaviour as the author gave it. Real customers change devices, travel and pay large bills more often, so real false-ticket rates will differ.
- The weak signals were designed by someone who knew the development campaigns.
- Rules look at fixed windows; accumulated risk forgets too, only more slowly. A patient enough attacker still stays below it.

Sources: Splunk [how risk-based alerting works](https://docs.splunk.com/Documentation/ES/7.1.0/RBA/HowRBAWorks) and [risk modifiers](https://docs.splunk.com/Documentation/ES/7.3.0/RBA/RiskModifiers).
