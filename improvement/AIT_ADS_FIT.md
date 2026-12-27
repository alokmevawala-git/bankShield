# Does the public dataset AIT-ADS fit our alert grouping? (2026-12-28)

**Answer: it fits partly.** It can test our grouping on attacks the author did not write, with good labels. But as our rules are today, the result would be poor, and we already know why: they do not know **machines**. So first add the machine to the rules, using two scenarios, then test once on the other six.

This was a feasibility check on one scenario (`russellmitchell`). It is not the evaluation. No rule was changed.

## What the dataset is
Eight runs of one attack plan on a small simulated company network, recorded with three detection tools (Wazuh, Suricata, AMiner). 2,655,821 alerts. Landauer et al. 2024, [arXiv 2308.12627](https://arxiv.org/abs/2308.12627), [data](https://zenodo.org/records/8263181), CC BY 4.0.

| Scenario | Alerts | Source address in a field | User in a field | Labelled attack | After joining repeats | Attack alerts then | of these with an address |
|---|---:|---:|---:|---:|---:|---:|---:|
| russellmitchell | 45,544 | 58% | 0.3% | 10,962 | 9,640 | 54 | 61% |
| fox | 473,104 | 92% | 0.1% | 419,918 | 12,819 | 52 | 71% |
| harrison | 593,948 | 93% | 0.0% | 472,062 | 22,446 | 61 | 62% |
| santos | 130,779 | 73% | 0.1% | 36,874 | 19,700 | 52 | 54% |
| shaw | 70,782 | 55% | 0.6% | 6,061 | 16,205 | 37 | 35% |
| wardbeck | 91,257 | 60% | 0.2% | 6,099 | 22,876 | 47 | 53% |
| wheeler | 616,161 | 90% | 0.0% | 430,553 | 35,163 | 57 | 65% |
| wilson | 634,246 | 88% | 0.1% | 434,721 | 34,900 | 58 | 71% |

- *Joining repeats*: the same rule, machine, address and user again within 60 seconds counts as one alert. Without it, directory and WordPress scans are over 99% of the attack alerts in `russellmitchell`, and any method that finds one scan looks perfect.
- Every alert names the machine that reported it. That is the only entity all alerts have.
- The seven other scenarios were only counted, never grouped.

## How good the labels are
Better than we thought.
- `labels.csv` has only the start and end of each attack phase. In `russellmitchell` 1,057 of the 12,015 alerts inside those times have no attack label, for example 375 ordinary mail logins during the data theft.
- The authors also publish **a label for each alert** in their repository (`alerts_csv.zip`, 3.4 MB, downloaded with the user's permission). It comes from marks on the original log lines. All 45,544 rows of `russellmitchell` match our alerts exactly; the other seven matched too, because the script stops on any alert without a label.
- In `harrison` and `santos` 46,482 and 25,709 attack alerts lie **outside** the phase times, so the times alone would be wrong there.
- Weak point: the labels miss some real attack alerts, for example the reverse shell. Alerts without a label that are far more frequent than usual inside a phase are therefore "unknown" and not scored (179 of 9,640).

## How our rules can read the alerts
| Alert field | Our entity | Remark |
|---|---|---|
| `srcip`, `src_ip` | Source address | For answers from a server this is the server, not the attacker |
| Address or user in the log line inside the alert | Source address, user | Read by a pattern, nothing guessed |
| `root`, `www-data` | Not used | Exist on every machine |
| **Machine that reported** | **None** | The gap |
| Accounts, sessions, transfers | None | No bank data, must not be invented |
| Tactic | Only where the rule names exactly one | Several tactics for one rule: unknown |
| Risk score | Not computed | AMiner alerts have no severity. For this test every alert may open an incident |

**Version 2 can hardly show anything here.** Following money, collecting accounts and spraying never occur. Only two of its parts are active: the owner of an account and somebody else are kept apart, and the order of the steps does not matter.

## What happens in the attack
The attacker scans from an own address, then comes in through the company VPN. From there every request carries the address of the VPN gateway, which staff use as well. The later steps (new user, administrator rights, password cracking) leave no address at all. So addresses connect the scans and the web shell, and one staff account adds a few alerts. Most of the rest hangs together only through the attacked machine, and the password cracking and the data theft are reported by other machines.

## Small try on `russellmitchell`
Precision, recall and F1 are BCubed over the labelled attack alerts, each of the 8 attack steps counting the same.

| Method | Incidents | Precision | Recall | F1 | Steps in the best incident | Ordinary alerts in it |
|---|---:|---:|---:|---:|---:|---:|
| One incident per alert | 9,640 | 100% | 2% | 4% | 1 of 8 | 0 |
| **Time only** (new incident after 15 quiet minutes) | 50 | 84% | 78% | **81%** | 7 of 8 | 2 of 50 |
| **Same machine**, 1 hour | 162 | 91% | 35% | **51%** | 6 of 8 | 0 of 28 |
| Same machine, 72 hours | 11 | 24% | 36% | 29% | 6 of 8 | 50 of 78 |
| Same address, 1 hour | 1,484 | 92% | 15% | 25% | 4 of 8 | 3 of 20 |
| Same address, 72 hours | 1,168 | 50% | 15% | 23% | 4 of 8 | 298 of 315 |
| Version 1 | 2,232 | 44% | 25% | 32% | 6 of 8 | 318 of 342 |
| Version 2 | 2,252 | 45% | 16% | 24% | 4 of 8 | 298 of 315 |

With the plain fields only, without the log line, version 1 reaches 15% and version 2 13%.

What this says, for one scenario only:
1. Our rules lose clearly against two very simple methods. Version 1 is a little better than grouping by address, version 2 about the same.
2. The 72 hours we chose for slow attacks on a bank are far too long for a noisy network: the best incident is more than 90% ordinary alerts.
3. **Time only** looks best because there is one attack in four days, on a quiet night. With several attacks at once it would join them all. The dataset cannot show this weakness, so the comparison is unfair in its favour. Say so with any result.
4. Version 1 is slow here: 522 seconds, against 182 for version 2. An address used by five or more people counts as weak evidence, so its alerts open many incidents, and each new alert is compared with all of them (G70).

## Proposed plan
| Step | What | Size |
|---|---|---|
| 1 | Add the machine as an entity and a shorter window for network alerts, as an option that is off for the bank. Existing results must stay identical | Medium |
| 2 | Develop on the two smallest scenarios only: `russellmitchell` and `shaw` | Medium |
| 3 | Write down the measure, the methods and the expected claim, freeze and commit | Small |
| 4 | One run on the other six: versions 1 and 2 as they are, the new option, and the simple methods | Small; about 2 hours of computing (estimate), mostly for version 1 |
| 5 | A second test with **several attacks at once**: shift the recorded scenarios onto the same days. Shows whether "time only" breaks down | Medium |

- **Measure:** BCubed F1 with equal weight per attack step, attack steps in the best incident, and ordinary alerts in it. Paired test over the six scenarios.
- **Possible claim:** "On six recorded attacks by other researchers, grouping reaches X, against Y for simple methods." Not: that the bank rules work on foreign attacks.
- **Limits:** the eight attacks follow the same plan, so six results are not six independent proofs. A company network, not a bank. We saw counts of all scenarios and the grouping of one.
- If step 5 is left out, "time only" will probably win, and the honest statement is that this data cannot tell the methods apart.
- The same data can also test the **accumulated risk** (RQ2) against a published method, see [IMPROVEMENT_IDEAS.md](IMPROVEMENT_IDEAS.md), number 2. This also needs the machine as an entity.

A project on GitHub ([AlertGraph](https://github.com/safamarzouk/AlertGraph-Hybrid-Attack-Correlation)) reports a BCubed value of 0.49 on all eight scenarios, with other data preparation, so the numbers cannot be compared directly.

## Repeat it
```
backend\.venv-win\Scripts\python -I eval\ait_ads_fit.py counts
backend\.venv-win\Scripts\python -I eval\ait_ads_fit.py try
```
The data lies in `eval/external/raw/` and is not in git. Checksums: `ait_ads.zip` MD5 `43db6b1f0996e0024befd617706c50e9`, `alerts_csv.zip` SHA-256 `2bf1a81527a3fe15d92079a7834c9d77c5305546e15569657d2097d6294825c3` (repository commit `ce927dd`, GPL-3.0).
