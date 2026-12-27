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

## Known limits
- One spray from many addresses is still split: C3 gives about 6 incidents at fast speed, and the largest holds 43% of its alerts.
- When many attacks hit the same customers at once, about one incident per run mixes two attacks.
- An attacker who changes address, user and account between steps leaves nothing to link.
- An attacker can type a victim's name in failed logins. That is weak evidence, so it cannot pull a victim's incident into another one by a single name.
- Different attackers on the same victim at the same time end up in one incident.

Sources: [Defender correlation](https://learn.microsoft.com/en-us/defender-xdr/alerts-incidents-correlation), [Google SecOps alert grouping](https://docs.cloud.google.com/chronicle/docs/soar/investigate/working-with-alerts/alert-grouping-mechanism-admin), [Wilkens et al.](https://arxiv.org/pdf/2103.14628), [Amigó et al.](https://www.doi.org/10.1007/S10791-008-9066-8).
