# Temporal correlation engine: design (P4)

Written before the code, 2026-12-26. Parameters marked *tuned* are chosen on development campaigns only and then frozen; results are in `lab/results/correlation.md`.

## Goal
Turn many alerts about one attack into **one incident that shows the attack as an ordered chain**, without hiding unrelated alerts inside it. This answers RQ1: less analyst work without losing multi-stage campaigns.

## How it works
1. **Entities.** Each alert gets the user, source IP, session and accounts of its event, normalized (case, IPv6 forms) and indexed by time.
2. **Links.** Two alerts are linked when they share an entity within a time window (*tuned*). Every link is stored with its reason, so an analyst can see why alerts were grouped.
3. **Plausibility.** The tactic order must make sense. Alerts whose order is implausible (for example new reconnaissance after the money has left) are shown as related, not grouped.
4. **Incident.** Alerts joined by strong, plausible links form one incident. An incident that spans several tactics is an attack chain.

### Strong and weak evidence
Sharing an entity does not always mean sharing an attacker. A strong link groups alerts. A weak link only marks them as related.

| Shared entity | Evidence |
|---|---|
| Same event, session, or sending account | Strong |
| User who is logged in | Strong |
| User name typed in a failed login | Weak: anyone can type a name, and one spray touches many. Strong only when that user is the real target (5 or more failures in 2 minutes, or guessing from many addresses) |
| Source IP | Strong, unless 5 or more users logged in from it (an office or mobile carrier). It stays strong when the rule is about the address itself (spraying) |
| Receiving account | Weak, because it can be a shop. Strong when the rule is about that account (mule fan-in) |

Weak evidence adds up: two incidents of the same rule that share several different weak entities (*tuned*) are merged. This is how one spray from many addresses becomes one incident.

### Tactic order
- Reconnaissance can lead to anything. Nothing leads back to reconnaissance.
- Impact leads only to impact or exfiltration.
- All other steps can follow each other, because real attackers loop.

Kill-chain filtering follows the idea of Wilkens et al. (arXiv 2103.14628). The table itself is ours.

## Rules that protect the analyst
| Rule | Why |
|---|---|
| Resolved and closed incidents are never reopened. New alerts open a new, related incident | Same as Microsoft Defender and Google SecOps |
| Two incidents that people are already working on are not merged, only marked as related | Defender does not merge incidents assigned to different people |
| A merged incident is kept with status `MERGED` and points to the surviving one. Its notes stay visible | Nothing disappears; audit log entry for every merge |
| An incident covers at most 30 days | Stops one busy entity from collecting alerts forever |
| If correlation fails, the alert still opens its own incident as before | A fault must never hide an alert |
| Low-risk alerts do not open an incident, but are added when a linked serious alert arrives | The chain shows its early steps |
| One lock per database while grouping | Two alerts arriving together cannot open two incidents |

## Storage
New tables `incident_members`, `detection_entities`, `detection_links`, and new columns on `incidents`. Changes are versioned with Alembic (`backend/migrations`). `seed.py` upgrades a new or an existing database.

## API
- `GET /incidents/{id}/chain`: ordered stages, main attack path, alerts, links with reasons, entities, related incidents.
- `GET /incidents` hides merged incidents unless `include_merged=true`.

## How it is measured
| Metric | Meaning |
|---|---|
| Alerts per incident | Workload |
| BCubed precision | Of the alerts grouped with an alert, how many belong to the same attack. False alerts count as wrong |
| BCubed recall | Of the alerts of the same attack, how many are grouped with it |
| Stage completeness | Share of an attack's detected tactics that its best incident shows |
| Time to first incident | Attack start to first incident |

BCubed is a standard clustering metric (Amigó et al., 2009, *Information Retrieval* 12). Compared with: one incident per alert (before), grouping by IP only, and the engine without weak/strong evidence or without tactic order. Tuned on seeds 1 to 5, checked once on seeds 11 to 20. C2 and C4 stay out until P8.6.

## Results (short)
Full tables: `lab/results/correlation.md` and `correlation_tuning.md`. Event-level lab, development campaigns only.
- **Frozen settings:** 72 h window, 2 shared weak entities. 48 h scores almost the same (0.7399 against 0.7403), so the exact window matters little.
- **Against one incident per alert:** 7 to 10 alerts per incident at normal load instead of 1, and clearly better grouping everywhere (F1 +21 to +62 points).
- **Against grouping by source IP only:** clearly better only when many attacks overlap (crowded, normal speed: +5.5 points). Clearly worse on C7 (-6.4 points) and at normal load, low-and-slow (-2.6 points). No clear difference elsewhere. Re-run on 2026-12-27 after the S3 fix; before it, crowded and fast was also clearly better (+2.3) and the slow difference was not clear. S3 and C6 misuse the same account, so the engine joins them and is marked down for it.
- **Weak and strong evidence** matters when addresses are shared or attacks overlap at fast and normal speed (+15 to +21 points). At low-and-slow speed and normal load there is no clear difference.
- **Tactic order added nothing measurable** on these campaigns, because the lab attacks run in kill-chain order. **It does harm when an attacker works in another order** (P8.2, reversed steps): F1 is 4.8, 5.0 and 9.7 points lower (fast, normal, low-and-slow) than without it, and at low-and-slow speed 10.9 points lower than grouping by source IP. The rules were frozen, so it is still in the code. It should be switched off or made optional in later work, and the thesis must not claim a gain from it.
- **Significance (P8.3):** over all streams and speeds there is **no difference** between the engine and grouping by source IP (-0.2 points F1, p 0.83). After correction, the engine is better in one of 11 cases (crowded, normal speed) and worse in two (C7, fast and normal).
- **Held-out campaigns (P8.6), one run:** F1 100% against 80% for grouping by source IP at fast and normal speed, equal at low-and-slow. These are only two attacks that share nobody, so this is weak evidence.
- **Where the engine helps (P8.2):** when the attacker changes addresses. F1 is then 69 to 80% against 21 to 45% for grouping by source IP (+24 to +59 points).

How the test itself changed: after a first look at seed 1, the *shared addresses* stream was added, because every lab attacker has a private address and that favours IP grouping. *Crowded* was reduced from three copies to two, and copies of C6 count as one attack because they use one account. All of this was done before the settings were compared. The final seeds were run once.

## Version 2: additions for banking (P8.7)
Version 1 is everything above. It is the version of the final evaluation and stays the default in the code, for tests and experiments. Since 2026-12-29 the start scripts (`deploy/*/start.*`) switch version 2 on for the running system; `CORRELATION_VERSION` in `backend/.env` or the environment chooses another one. It counts for new alerts. Incidents that exist already are not regrouped. The risk score uses version 1 in both cases.

| Weak point of version 1, seen in P8 | What version 2 does |
|---|---|
| An intruder and the owner use the same account, so their alerts were joined | The address where a user was first seen logged in (last 90 days) is the *usual address*. Alerts from the usual address and from other addresses are two identities. They are shown as related |
| People who paid two collecting accounts joined both cases | In a mule fan-in alert only the collecting account is strong evidence. Several shared users join two incidents only for password guessing rules |
| One spray from many addresses was split | Two addresses with a spraying alert belong together if they tried the passwords of 2 or more of the same users within 72 h |
| Nothing linked a theft with the mule who sends the money on | If money arrived in an account (with an alert) and the account then sends money (with an alert), both belong together. A shop or exchange that 5 or more accounts pay links nobody, unless it was reported for collecting money |
| Steps in an unusual order split an attack (G34) | The order is still computed and shown, but no longer decides about grouping |

Code: `backend/app/correlation/banking.py`, `config.py` (`V1`, `V2`). Tests: `backend/tests/test_correlation_v2.py`.

**How it was tested.** Six new attacks (H1 to H6) were written and committed (`a8a5a2b`) before version 2 was designed. Version 2 was built on development attacks only and frozen (`4cbf3f2`). Then both versions ran once on the new attacks. Event-level lab only.

| BCubed F1 | Same source IP | Version 1 | Version 2 |
|---|---|---|---|
| New attacks, fast | 57.4% | 64.1% | 93.1% |
| New attacks, normal | 49.4% | 59.6% | 96.8% |
| New attacks, low-and-slow | 65.2% | 77.6% | 93.0% |

- New attacks: version 2 is 27.2 points better than version 1 (21.8 to 32.6, corrected p 0.008) and 36.9 better than grouping by source IP. Known attacks with new seeds: +12.1 and +14.2.
- Never worse than version 1 on average in any stream and speed; equal where there is nothing to improve.
- On the development attacks each addition helped. The largest are the spray (+5.2 points alone) and owner and intruder apart (+2.9).
- One shared victim instead of two scored 0.6 points higher on the development attacks. Two was kept, because one customer who mistypes at two places is no evidence of an attack.
- Full tables: `lab/results/p8_correlation_v2_develop.md`, `p8_correlation_v2_final.md`.

**What limits this result**
- The same author wrote the attacks and both versions, and knew the weak points of version 1 when writing H1 to H6. H1, H2 and H3 contain exactly what version 2 was then built for (mules, a spray from many addresses, an unusual order).
- The spray H2 makes up more than half of the alerts at fast and normal speed, so it carries much of the gain.
- Not solved: H4 and H5 are two crimes on one customer, both from unusual addresses, and are still joined. Money that is sent on after more than 72 h is not linked. At low-and-slow speed the *bank cases* stay slightly below grouping by source IP (69.3 against 71.6%).
- If the intruder is the first person seen on an account, or the owner uses several addresses, the usual address is wrong. Then one case can be split in two, which version 1 would not do. Both parts are shown as related, and no alert is lost.
- Finding the usual address takes about 13 ms per alert with 200,000 stored events and grows with their number (G67). Solved after the evaluation with an index (migration 0007): below 1 ms.

## Option: machines (G69)
For alerts of network tools, off by default (`CORRELATION_MACHINES=true` in `backend/.env`). An event may name its machine as `host` in its metadata.
- Alerts of one machine belong together within **1 hour** of silence. For such alerts the hour also applies to address and user, instead of 72 hours.
- **Routine alerts:** a rule that already fired 5 times on the machine within 24 hours links only to its own kind.
- Weak evidence does not add up for these alerts.
- Versions 1 and 2 are unchanged: 297 of 297 stored lab results (development attacks, seeds 1 to 3) are identical.
- **Result on six recorded attacks by other researchers:** F1 68.7% against 49.7% for grouping by machine (+19.0 points, better in all six, p 0.031), and 27 to 30% without the option. Details and limits: `AIT_ADS_FIT.md`.
- The risk score does not know machines.

## Known limits
- One spray from many addresses is still split: C3 gives about 6 incidents at fast speed, and the largest holds 43% of its alerts.
- When many attacks hit the same customers at once, about one incident per run mixes two attacks.
- An attacker who changes address, user and account between steps leaves nothing to link.
- An attacker can type a victim's name in failed logins. That is weak evidence, so it cannot pull a victim's incident into another one by a single name.
- Different attackers on the same victim at the same time end up in one incident.

Sources: [Defender correlation](https://learn.microsoft.com/en-us/defender-xdr/alerts-incidents-correlation), [Google SecOps alert grouping](https://docs.cloud.google.com/chronicle/docs/soar/investigate/working-with-alerts/alert-grouping-mechanism-admin), [Wilkens et al.](https://arxiv.org/pdf/2103.14628), [Amigó et al.](https://www.doi.org/10.1007/S10791-008-9066-8).
