# 5 Evaluation

Every number from a result file in this chapter is put into the text by a script (`scripts/thesis.py`) and not typed by hand. A test fails if a number and its file no longer agree.

## 5.1 How to read the results

Three kinds of data are used, and they carry different weight.

| Data | Made by | What it can show |
|---|---|---|
| Event-level lab | The author, who also wrote the rules | Whether a method works as designed, and which of two methods is better *on these attacks*. **It only generates events and is not an attack on a real bank application** |
| Demo bank in an isolated virtual machine | The author | Whether the chain from a real request to an incident works. The demo bank is a deliberately weak target |
| Public texts, web traffic and recorded attacks | Other people | How rules and methods do on data the author did not write |

**Rules of the evaluation.** Settings were chosen on development data and then frozen. Final data was used once. After a final run nothing was tuned, and the run was not repeated. A result that went against the design was kept.

## 5.2 Method

**Attacks.** Seven campaigns with several steps and five single-step scenarios.

| ID | Campaign | Use |
|---|---|---|
| C1 | Account takeover and transfer | Development |
| C2 | Web attack | **Held out** |
| C3 | Password spraying | Development |
| C4 | Structuring: transfers just under the limit | **Held out** |
| C5 | Takeover from a far place | Development |
| C6 | Insider who reads many records | Development |
| C7 | Structuring with mule account and ordinary look-alikes | Development |
| S1 to S5 | Password guessing, SQL injection, privilege abuse, large transfer, command injection | Development |
| A1 to A5 | Attackers who know the limits | Written after the rules were frozen |
| H1 to H6 | New attacks for version 2 | **Held out**, written before version 2 was designed |

**Streams.** *Normal load*: one of each attack among ordinary traffic, every attacker with an own address. *Shared addresses*: customers, staff and most attackers share 3 addresses. *Crowded*: two of each attack at once on the same 60 customers. *Roaming customers*: 3 in 10 customers sometimes use one of 10 mobile addresses.

**Measures for grouping.** BCubed precision says how many of the alerts grouped with an alert belong to the same attack; BCubed recall says how many alerts of the same attack are grouped with it [17]. F1 is their harmonic mean. A false alert inside an incident counts as an error.

**Measures for detection.** An attack counts as *found* when at least one alert or ticket belongs to it. This does not mean that every step was seen, or that it was seen in time.

**Statistics.** The random seed is the unit, never the single event, because events of one attack are not independent. Means have a 95% t interval over 10 seeds. Differences are tested with an exact two-sided sign-flip test, paired by seed, and corrected with the method of Holm [18]. Shares have Wilson intervals [19]. A small p value says that a difference is not chance *in this generator*. It says nothing about other attacks.

## 5.3 Detection rules

**Payload texts.** 806 texts were collected: 684 attacks, of which 536 come from public collections, and 122 ordinary texts that are difficult on purpose, such as "O'Brien". They were split into training, validation and test parts; the test part was frozen and used once at the end.

<!--=table.payload-->
| Rule | First rules: found | ordinary flagged | Final rules: found | ordinary flagged | Test split: found | ordinary flagged |
|---|---|---|---|---|---|---|
| SQL injection | 59.4% | 15 of 97 | 61.6% | 1 of 97 | 57.1% | 0 of 25 |
| Command injection | 25.7% | 3 of 97 | 76.3% | 0 of 97 | 70.3% | 0 of 25 |
| Path traversal | 44.4% | 0 of 97 | 97.0% | 0 of 97 | 91.7% | 1 of 25 |
| Scanner name | 80.0% | 0 of 97 | 85.0% | 0 of 97 | 80.0% | 0 of 25 |
| Any rule | 50.4% | 18 of 97 | 73.4% | 1 of 97 | 68.4% | 1 of 25 |
<!--/-->

The first two pairs of columns are training and validation data (<!--=dev.all.n-->548<!--/--> attack texts), on which the rules were improved. The last pair is the test split. There, <!--=test.all-->68.4%<!--/--> of <!--=test.all.n-->136<!--/--> attack texts were found (95% interval <!--=test.all.ci-->60.2 to 75.6<!--/-->).

The difference between the authors is large. In the test split the rules find <!--=test.author-->96.2%<!--/--> of the attacks written by the author and <!--=test.public-->61.8%<!--/--> of the public ones (<!--=test.public.ci-->52.5 to 70.3<!--/-->). **The public number is the more honest one.** Everything in this thesis that rests only on the author's own attacks should be read with this difference in mind.

**Campaigns.** Share of attack events that raise an alert, mean over 10 seeds (event-level lab):

<!--=table.coverage-->
| Campaign | First rules, fast | Final rules, fast | First rules, normal | Final rules, normal | First rules, low-and-slow | Final rules, low-and-slow |
|---|---|---|---|---|---|---|
| C1 | 75.0% | 77.0% | 35.0% | 41.0% | 35.0% | 40.0% |
| C3 | 20.6% | 60.2% | 0.0% | 60.1% | 0.0% | 24.2% |
| C5 | 0.0% | 25.0% | 0.0% | 17.5% | 0.0% | 17.5% |
| C6 | 0.0% | 86.6% | 0.0% | 86.9% | 0.0% | 86.6% |
<!--/-->

New rules for spraying, impossible travel, structuring and insiders brought campaigns into view that raised no alert before. Many single steps, such as the successful login of a thief, still raise none.

## 5.4 RQ1: does correlation help?

**Less work.** At normal load the first version turns the alerts of a run into far fewer incidents:

<!--=table.workload-->
| Speed | Alerts | Incidents | Alerts per incident | BCubed precision | BCubed recall |
|---|---|---|---|---|---|
| fast | 142.0 | 13.8 | 10.3 | 78.1% (73.2 to 82.9) | 68.5% (65.2 to 71.7) |
| normal | 107.1 | 12.1 | 8.9 | 82.8% (77.5 to 88.1) | 68.7% (62.9 to 74.5) |
| low-and-slow | 64.6 | 9.3 | 6.9 | 90.3% (86.2 to 94.3) | 88.3% (84.0 to 92.5) |
<!--/-->

At normal speed <!--=load.normal.alerts-->107.1<!--/--> alerts become <!--=load.normal.incidents-->12.1<!--/--> incidents on average. Without grouping, every alert was an incident.

**But not better than a simple method.** Fewer incidents are also reached by putting all alerts of one source address together. The planned main test compares the two:

<!--=table.main-->
| Question | Mean difference | p | p, corrected | Clear at 5%? |
|---|---|---|---|---|
| RQ1: full engine minus grouping by source IP, BCubed F1 | -0.2 (-2.4 to +2.0) | 0.834 | 0.834 | no |
| RQ2: accumulated risk minus alerts alone, attacks found | +17.5 (+16.0 to +19.0) | 0.002 | 0.006 | yes |
| RQ2: accumulated risk minus the simple count, attacks found | +3.0 (+1.6 to +4.3) | 0.004 | 0.008 | yes |
<!--/-->

For RQ1 there is **no difference**: <!--=rq1-->-0.2<!--/--> points of F1 (<!--=rq1.ci-->-2.4 to +2.0<!--/-->), p <!--=rq1.p-->0.834<!--/-->. The details show where the methods differ:

<!--=table.rq1-->
| Stream | Speed | Mean difference | p, corrected | Clear at 5%? |
|---|---|---|---|---|
| crowded | fast | +1.6 (-0.3 to +3.5) | 0.551 | no |
| crowded | normal | +5.5 (+3.3 to +7.7) | 0.021 | yes, better |
| crowded | low-and-slow | +1.2 (-3.3 to +5.7) | 1.000 | no |
| normal load | fast | -1.3 (-4.5 to +1.9) | 1.000 | no |
| normal load | normal | +1.0 (-3.9 to +5.9) | 1.000 | no |
| normal load | low-and-slow | -2.6 (-4.5 to -0.7) | 0.172 | no |
| shared addresses | fast | +3.6 (-0.3 to +7.4) | 0.492 | no |
| shared addresses | normal | +3.2 (-1.7 to +8.0) | 0.850 | no |
| shared addresses | low-and-slow | -1.8 (-4.6 to +1.1) | 0.850 | no |
| C7 | fast | -6.4 (-9.4 to -3.5) | 0.039 | yes, worse |
| C7 | normal | -6.4 (-9.4 to -3.5) | 0.039 | yes, worse |
<!--/-->

After correction, the engine is better in one case (crowded, normal speed) and worse in two (C7, fast and normal). In C7, harmless payments join the attack through a shared customer.

**Which part does what.** BCubed F1 with parts switched off:

<!--=table.f1-->
| Stream | Method | Fast | Normal | Low-and-slow |
|---|---|---|---|---|
| normal load | one incident per alert (before P4) | 31.2% (26.7 to 35.7) | 28.5% (23.5 to 33.5) | 26.7% (23.9 to 29.5) |
| normal load | same source IP | 74.1% (73.6 to 74.6) | 73.9% (73.6 to 74.3) | 91.6% (89.6 to 93.7) |
| normal load | all entities, no weak or strong evidence | 70.2% (66.9 to 73.6) | 76.7% (74.0 to 79.4) | 90.0% (86.6 to 93.3) |
| normal load | without tactic order | 72.8% (69.8 to 75.8) | 74.9% (69.9 to 79.9) | 89.0% (86.4 to 91.7) |
| normal load | full engine | 72.8% (69.8 to 75.8) | 74.9% (69.9 to 79.9) | 89.0% (86.4 to 91.7) |
| shared addresses | one incident per alert (before P4) | 30.2% (25.7 to 34.7) | 27.2% (22.0 to 32.3) | 26.7% (23.9 to 29.5) |
| shared addresses | same source IP | 65.0% (63.4 to 66.6) | 67.0% (65.8 to 68.3) | 86.5% (80.5 to 92.6) |
| shared addresses | all entities, no weak or strong evidence | 47.6% (40.4 to 54.9) | 53.8% (44.8 to 62.8) | 85.6% (77.3 to 93.9) |
| shared addresses | without tactic order | 68.6% (64.8 to 72.3) | 70.2% (65.1 to 75.3) | 84.3% (77.1 to 91.6) |
| shared addresses | full engine | 68.6% (64.8 to 72.3) | 70.2% (65.1 to 75.3) | 84.7% (77.6 to 91.9) |
| crowded | one incident per alert (before P4) | 34.2% (31.8 to 36.7) | 34.1% (31.4 to 36.7) | 27.1% (25.5 to 28.7) |
| crowded | same source IP | 67.8% (67.3 to 68.3) | 65.2% (64.6 to 65.8) | 77.5% (75.9 to 79.1) |
| crowded | all entities, no weak or strong evidence | 48.0% (46.3 to 49.8) | 55.7% (53.4 to 58.0) | 79.1% (73.8 to 84.5) |
| crowded | without tactic order | 69.4% (67.5 to 71.2) | 70.7% (69.0 to 72.4) | 78.7% (73.7 to 83.7) |
| crowded | full engine | 69.4% (67.5 to 71.3) | 70.7% (69.0 to 72.4) | 78.7% (73.7 to 83.7) |
<!--/-->

- Distinguishing *strong and weak evidence* is necessary when addresses are shared or attacks overlap at fast and normal speed. Without it, one shared address pulls everything together.
- *The order of tactics added nothing.* The rows with and without it are practically equal.

**Answer to RQ1 for version 1:** correlation reduces the number of items by a factor of <!--=load.low-and-slow.per-->6.9<!--/--> to <!--=load.fast.per-->10.3<!--/--> at normal load. Grouping by source address leaves a few more incidents there, and fewer when addresses are shared, at the same overall quality.

## 5.5 Attackers who know the limits

Five attacks were written after the rules were frozen. The attacker knows every limit exactly, which is the hardest case.

<!--=table.adaptive-->
| Stream | Speed | Alerts alone | + simple count | + accumulated risk |
|---|---|---|---|---|
| no adaptation | fast | 100.0% | 100.0% | 100.0% |
| no adaptation | normal | 100.0% | 100.0% | 100.0% |
| no adaptation | low-and-slow | 80.0% | 100.0% | 98.0% (93.5 to 100.0) |
| changing addresses | fast | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) |
| changing addresses | normal | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) | 96.0% (90.0 to 100.0) |
| changing addresses | low-and-slow | 62.0% (57.5 to 66.5) | 84.0% (78.0 to 90.0) | 82.0% (77.5 to 86.5) |
| under the limits | fast | 62.0% (53.9 to 70.1) | 80.0% (73.3 to 86.7) | 86.0% (74.2 to 97.8) |
| under the limits | normal | 42.0% (33.9 to 50.1) | 56.0% (46.9 to 65.0) | 62.0% (49.5 to 74.5) |
| under the limits | low-and-slow | 20.0% | 52.0% (44.6 to 59.4) | 40.0% |
| encoded payloads | fast | 100.0% | 100.0% | 100.0% |
| encoded payloads | normal | 100.0% | 100.0% | 100.0% |
| encoded payloads | low-and-slow | 80.0% | 100.0% | 98.0% (93.5 to 100.0) |
| reversed order | fast | 100.0% | 100.0% | 100.0% |
| reversed order | normal | 100.0% | 100.0% | 100.0% |
| reversed order | low-and-slow | 80.0% | 100.0% | 98.0% (93.5 to 100.0) |
| everything at once | fast | 78.0% (73.5 to 82.5) | 78.0% (73.5 to 82.5) | 86.0% (76.3 to 95.7) |
| everything at once | normal | 54.0% (47.1 to 60.9) | 56.0% (50.0 to 62.0) | 60.0% (50.5 to 69.5) |
| everything at once | low-and-slow | 20.0% | 44.0% (38.0 to 50.0) | 40.0% |
<!--/-->

- **Staying just under the limits works.** Alerts alone find <!--=adaptive.none.alerts-->100/100/80%<!--/--> of the attacks (fast, normal, low-and-slow) without adaptation, but only <!--=adaptive.under.alerts-->62/42/20%<!--/--> when the attacker stays under every limit. Accumulated risk brings this back to <!--=adaptive.under.risk-->86/62/40%<!--/-->.
- At low-and-slow speed **the simple count of weak signals is better** than accumulated risk: <!--=adaptive.under.count.low-and-slow-->52%<!--/--> against <!--=adaptive.under.risk.low-and-slow-->40%<!--/-->.
- Changing addresses: alerts find <!--=adaptive.moving.alerts-->96/96/62%<!--/-->, with accumulated risk <!--=adaptive.moving.risk-->96/96/82%<!--/-->.
- Disguised texts cost alerts, but no whole attack was missed because of them.

The same attacks show where correlation does help:

<!--=table.adaptive.f1-->
| Stream | Speed | F1, same source IP | F1, full engine | Minus same source IP | Minus engine without tactic order |
|---|---|---|---|---|---|
| changing addresses | fast | 44.7% (41.5 to 47.9) | 69.1% (65.3 to 72.9) | +24.4 (+17.9 to +30.8) | +0.0 |
| changing addresses | normal | 40.0% (37.2 to 42.8) | 71.7% (69.6 to 73.7) | +31.6 (+28.1 to +35.2) | +0.0 |
| changing addresses | low-and-slow | 20.9% (18.4 to 23.5) | 79.8% (78.3 to 81.3) | +58.9 (+55.3 to +62.4) | +0.0 |
| under the limits | fast | 79.1% (74.8 to 83.4) | 63.7% (57.5 to 69.9) | -15.4 (-17.7 to -13.1) | +0.0 |
| under the limits | normal | 97.7% (95.3 to 100.0) | 97.7% (95.3 to 100.0) | +0.0 | +0.0 |
| under the limits | low-and-slow | 100.0% | 100.0% | +0.0 | +0.0 |
| reversed order | fast | 72.5% (72.0 to 72.9) | 69.3% (64.1 to 74.5) | -3.1 (-8.2 to +2.0) | -4.8 (-5.4 to -4.2) |
| reversed order | normal | 73.4% (72.9 to 73.9) | 70.8% (66.2 to 75.3) | -2.6 (-6.9 to +1.7) | -5.0 (-5.6 to -4.3) |
| reversed order | low-and-slow | 90.3% (88.6 to 92.0) | 79.5% (77.7 to 81.2) | -10.9 (-11.9 to -9.8) | -9.7 (-10.3 to -9.2) |
<!--/-->

- If the attacker **changes addresses**, the engine is <!--=moving.fast-->+24.4<!--/-->, <!--=moving.normal-->+31.6<!--/--> and <!--=moving.low-and-slow-->+58.9<!--/--> points better than grouping by address. This is expected: a method that knows only addresses must fail here.
- If the attacker stays **under the limits** at fast speed, the engine is clearly *worse* than grouping by address (see the table). At the other speeds both are equal.
- If the attacker works in **reversed order**, the check of tactic order makes the result *worse*: <!--=order.fast-->-4.8<!--/-->, <!--=order.normal-->-5.0<!--/--> and <!--=order.low-and-slow-->-9.7<!--/--> points against the same engine without it. **No gain may be claimed for the order of tactics in this thesis.** Version 2 only shows the order.

## 5.6 Held-out campaigns C2 and C4

C2 and C4 were kept away from all decisions and run once at the end. In brackets: Wilson interval of the second number.

<!--=table.heldout-->
| Stream | Speed | C2 | C4 |
|---|---|---|---|
| held-out | fast | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| held-out | normal | 10, 10 (72% to 100%) | 10, 10 (72% to 100%) |
| held-out | low-and-slow | 10, 10 (72% to 100%) | 0, 10 (72% to 100%) |
<!--/-->

The numbers are runs of 10 in which the attack was found, first by alerts alone and then with accumulated risk. Slow structuring (C4, low-and-slow) is found only by accumulated risk. There was no false ticket. The simple count does as well as the score here. For grouping, the engine reaches <!--=heldout.fast.engine-->100.0%<!--/--> against <!--=heldout.fast.ip-->80.2%<!--/--> by address at fast speed, and both reach <!--=heldout.low-and-slow.engine-->100.0%<!--/--> at low-and-slow.

This is a weak hold-out: the author wrote both campaigns and had seen how the first rules did on them.

## 5.7 RQ1 again: version 2

Six new attacks (H1 to H6) were written and committed first. Version 2 was then designed on development attacks only, frozen, and both versions ran once.

<!--=table.v2-->
| Stream | Speed | same source IP | version 1 | version 2 | Version 2 minus 1 |
|---|---|---|---|---|---|
| new attacks | fast | 57.4% (54.2 to 60.5) | 64.1% (57.5 to 70.6) | 93.1% (90.1 to 96.0) | +29.0 (+21.4 to +36.6) |
| new attacks | normal | 49.4% (46.7 to 52.1) | 59.6% (51.4 to 67.8) | 96.8% (94.2 to 99.3) | +37.2 (+28.4 to +46.1) |
| new attacks | low-and-slow | 65.2% (62.3 to 68.2) | 77.6% (75.1 to 80.2) | 93.0% (90.6 to 95.3) | +15.3 (+14.9 to +15.8) |
| normal load | fast | 74.4% (73.7 to 75.1) | 72.4% (69.4 to 75.5) | 93.4% (92.4 to 94.3) | +20.9 (+17.9 to +24.0) |
| normal load | normal | 74.0% (73.6 to 74.5) | 72.7% (70.5 to 74.9) | 94.7% (93.3 to 96.0) | +21.9 (+19.9 to +24.0) |
| normal load | low-and-slow | 91.6% (90.3 to 93.0) | 89.2% (87.5 to 90.8) | 95.6% (93.4 to 97.7) | +6.4 (+4.5 to +8.3) |
| shared addresses | fast | 65.7% (64.0 to 67.5) | 68.2% (65.2 to 71.1) | 89.4% (88.0 to 90.8) | +21.3 (+18.0 to +24.5) |
| shared addresses | normal | 67.3% (65.8 to 68.7) | 67.0% (64.6 to 69.4) | 90.5% (89.2 to 91.7) | +23.5 (+20.8 to +26.1) |
| shared addresses | low-and-slow | 86.7% (82.9 to 90.5) | 85.7% (81.6 to 89.8) | 90.7% (86.4 to 95.1) | +5.1 (+2.5 to +7.6) |
| crowded | fast | 67.8% (67.2 to 68.4) | 68.3% (65.5 to 71.2) | 76.5% (73.9 to 79.1) | +8.1 (+7.0 to +9.3) |
| crowded | normal | 65.3% (64.6 to 66.0) | 69.9% (68.0 to 71.8) | 76.6% (73.6 to 79.7) | +6.7 (+4.6 to +8.8) |
| crowded | low-and-slow | 76.7% (75.9 to 77.5) | 76.9% (73.4 to 80.3) | 84.2% (80.6 to 87.7) | +7.3 (+5.1 to +9.5) |
| bank cases | fast | 77.2% (76.9 to 77.5) | 68.2% (64.8 to 71.6) | 82.5% (76.4 to 88.7) | +14.3 (+10.4 to +18.3) |
| bank cases | normal | 72.2% (71.9 to 72.4) | 64.1% (60.7 to 67.4) | 78.1% (72.8 to 83.4) | +14.0 (+12.0 to +16.0) |
| bank cases | low-and-slow | 71.6% (70.9 to 72.4) | 64.1% (61.0 to 67.2) | 69.3% (66.6 to 71.9) | +5.1 (+2.3 to +8.0) |
| changing addresses | fast | 44.8% (43.2 to 46.3) | 68.5% (66.4 to 70.7) | 76.2% (75.0 to 77.5) | +7.7 (+5.5 to +9.9) |
| changing addresses | normal | 39.9% (37.2 to 42.7) | 70.5% (68.6 to 72.5) | 76.2% (75.0 to 77.3) | +5.6 (+3.8 to +7.4) |
| changing addresses | low-and-slow | 23.1% (20.3 to 25.9) | 78.2% (76.6 to 79.8) | 80.4% (79.3 to 81.4) | +2.1 (+1.4 to +2.9) |
| reversed order | fast | 73.0% (72.6 to 73.4) | 64.7% (62.0 to 67.4) | 89.3% (86.8 to 91.8) | +24.6 (+22.1 to +27.1) |
| reversed order | normal | 73.6% (73.2 to 74.0) | 66.4% (64.2 to 68.6) | 92.4% (91.3 to 93.5) | +26.0 (+23.6 to +28.3) |
| reversed order | low-and-slow | 92.0% (90.6 to 93.3) | 80.3% (78.8 to 81.7) | 95.9% (94.0 to 97.8) | +15.6 (+14.0 to +17.2) |
<!--/-->

On the new attacks version 2 is <!--=v2.new.v1-->+27.2<!--/--> points better than version 1 (<!--=v2.new.v1.ci-->+21.8 to +32.6<!--/-->) and <!--=v2.new.ip-->+36.9<!--/--> better than grouping by address (<!--=v2.new.ip.ci-->+33.6 to +40.3<!--/-->); corrected p <!--=v2.new.v1.p-->0.008<!--/--> for both. On the known attacks with new seeds the differences are <!--=v2.known.v1-->+12.1<!--/--> and <!--=v2.known.ip-->+14.2<!--/--> points.

**What limits this result**

- The same author wrote the attacks and both versions, and knew the weak points of version 1 when writing H1 to H6. Three of the six contain exactly what version 2 was then built for.
- The spray H2 makes up more than half of the alerts at fast and normal speed and carries much of the gain.
- Two crimes on one customer at the same time (H4 and H5) are still joined.
- In the stream *bank cases* at low-and-slow speed, version 2 stays below grouping by address (<!--=v2.bank.v2-->69.3%<!--/--> against <!--=v2.bank.ip-->71.6%<!--/-->).

**Answer to RQ1:** general correlation of shared entities gave no measurable gain over the simplest method. Rules that know how banking attacks look did, on attacks by the same author.

## 5.8 RQ2: does accumulated risk find slow attacks?

<!--=table.risk-->
| Method | Attacks found, all speeds | Attacks found, low-and-slow | False tickets per run |
|---|---|---|---|
| Alerts alone | 80.7% | 58.3% | 0.00 |
| Simple count (5 weak signals in 30 days) | 95.3% | 93.3% | 0.83 |
| Accumulated risk | 98.2% | 96.9% | 0.47 |
| Without weak signals | 80.7% | 58.3% | 0.00 |
| Without fading | 98.7% | 98.3% | 0.68 |
| Without tactic diversity | 95.2% | 92.8% | 0.28 |
| Without chain context | 98.2% | 96.9% | 0.47 |
<!--/-->

Means over four streams, seeds 11 to 20. Accumulated risk finds <!--=rq2.alerts-->+17.5<!--/--> points more attacks than alerts alone (<!--=rq2.alerts.ci-->+16.0 to +19.0<!--/-->, corrected p <!--=rq2.alerts.pc-->0.006<!--/-->). In the slow runs the share rises from <!--=slow.alerts-->58.3%<!--/--> to <!--=slow.risk-->96.9%<!--/-->. One campaign weighs heavily here: C7 goes from no run to <!--=risk.c7-->10 of 10<!--/--> runs and makes up a quarter of this mean.

**Where the gain comes from**

- *Without weak signals the whole gain disappears.* They are the idea that matters.
- The difference to a **simple count** of the same signals is real but small: <!--=rq2.count-->+3.0<!--/--> points (<!--=rq2.count.ci-->+1.6 to +4.3<!--/-->, corrected p <!--=rq2.count.pc-->0.008<!--/-->), with fewer false tickets (<!--=false.risk-->0.47<!--/--> against <!--=false.count-->0.83<!--/--> per run).
- The bonus for different tactics helps a little.
- **Chain context adds nothing**, although it was the connection between the two halves of the design.
- **Fading adds no detection.** It only lowers the number of false tickets.

A slow ticket comes late, about 9 to 14 days after the start of the attack in the slow runs. The money may be gone by then.

**Other limits.** The ticket limit was varied afterwards:

![Figure 2: Attacks found and false tickets for other ticket limits. The limit in use was chosen before and not changed. Event-level lab.](../../lab/results/p8_sweep.svg)

A limit of 60 instead of 70 would find <!--=sweep.60.found-->99.1%<!--/--> instead of <!--=sweep.70.found-->98.2%<!--/-->, with <!--=sweep.60.false-->0.71<!--/--> instead of <!--=sweep.70.false-->0.47<!--/--> false tickets per run. The limit was not changed.

![Figure 3: Precision and recall of the extra tickets. Precision depends on how much ordinary traffic the lab makes and is not the precision to expect in a bank.](../../lab/results/p8_precision_recall.svg)

**Wrong blocks.** On average <!--=wrongful-->0.02<!--/--> addresses per run were blocked although a customer used them as well.

**Answer to RQ2:** yes, in this lab. The benefit comes from recording weak signals at all; the way of adding them up matters less.

## 5.9 Grouping of recorded attacks by other people

AIT-ADS contains alerts of three detection systems during eight runs of one attack plan in a simulated company network [14]. Two runs were used for development. The plan with method, measure and main test was committed before the other six were used, once.

Bank rules do not fit such data: most alerts name neither user nor source address, but all name a machine. Therefore the option "machines" was added (Section 3.9).

<!--=table.ads-->
| Method | F1 | Precision | Recall | Incidents per recording | Ours with machines minus this |
|---|---:|---:|---:|---:|---:|
| one incident per alert | 3.6% | 100.0% | 1.8% | 24,651 | +65.1 (+56.8 to +73.4) |
| time only, 15 min | 2.2% | 1.1% | 81.9% | 33 | +66.5 (+58.6 to +74.5) |
| same machine, 1 h | 49.7% | 69.8% | 38.7% | 214 | +19.0 (+14.9 to +23.1) |
| same address, 1 h | 26.9% | 59.2% | 17.6% | 3,006 | +41.8 (+32.8 to +50.7) |
| time only, 15 min, routine apart | 59.8% | 84.2% | 48.1% | 1,933 | +9.0 (-1.4 to +19.3) |
| same machine, 1 h, routine apart | 52.5% | 88.2% | 37.7% | 822 | +16.2 (+11.3 to +21.0) |
| version 1 | 29.5% | 47.0% | 22.4% | 4,518 | +39.2 (+31.0 to +47.4) |
| version 2 | 27.1% | 48.1% | 19.0% | 4,557 | +41.6 (+32.4 to +50.9) |
| version 1 + machines | 68.7% | 80.0% | 60.7% | 784 | +0.0 |
| version 2 + machines | 68.7% | 80.0% | 60.7% | 784 |  |
<!--/-->

- **Main test:** ours with machines against grouping by machine, <!--=ads.main-->+19.0<!--/--> points of F1 (<!--=ads.main.ci-->+14.9 to +23.1<!--/-->), better in all six runs, p <!--=ads.p-->0.031<!--/-->. With six pairs, <!--=six.pmin-->0.031<!--/--> is the smallest value that this test can give.
- **The strongest rival is not in the main test.** "Time only" with our rule for routine alerts reaches <!--=ads.time-->59.8%<!--/-->. The difference of <!--=ads.time.diff-->+9.0<!--/--> points is not clear (<!--=ads.time.diff.ci-->-1.4 to +19.3<!--/-->). So a good part of the gain comes from setting routine alerts apart. Time only works well here because there is one attack at a time; with all recordings on the same days it falls behind.
- **Without the option our rules do poorly**: <!--=ads.v1-->29.5%<!--/--> and <!--=ads.v2-->27.1%<!--/-->, less than grouping by machine.

The six runs follow one attack plan, so they are not six independent proofs, and a company network is not a bank.

## 5.10 Order of alerts by risk

An analyst with little time starts at the top of a list. On the same data the question was whether accumulated risk puts the alerts of the attack there. The rival is the method of Uetz et al. [9], written again from their paper, checked against published values, without its fifth part (aperiodicity) and using only the past, as a running system must.

<!--=table.auroc-->
| Method | AUROC | Attack in the top 10% | Attack in the top 1% | Ours with machines minus this |
|---|---:|---:|---:|---:|
| rule level only | 63.6% | 46% | 33% | +35.3 (+29.1 to +41.6) |
| alerts on the machine in 1 h | 16.1% | 0% | 0% | +82.8 (+75.1 to +90.5) |
| published, past only | 89.0% | 80% | 62% | +10.0 (-0.3 to +20.2) |
| published, looks 12 h ahead | 94.7% | 93% | 79% | +4.3 (-3.9 to +12.4) |
| published without rarity, past only | 76.1% | 53% | 39% | +22.9 (+11.0 to +34.8) |
| rarity only, past only | 96.6% | 95% | 83% | +2.4 (-2.4 to +7.2) |
| routine alerts last, then rule level | 97.6% | 98% | 48% | +1.3 (+0.3 to +2.4) |
| ours as it was | 53.1% | 22% | 0% | +45.8 (+38.4 to +53.2) |
| ours with machines | 98.9% | 98% | 92% |  |
<!--/-->

AUROC is the chance that an attack alert stands above an ordinary one; one half is guessing.

**The main test is not significant:** <!--=auroc.diff-->+10.0<!--/--> points (<!--=auroc.diff.ci-->-0.3 to +20.2<!--/-->), p <!--=auroc.p-->0.094<!--/-->. Our score was better on five of six runs, but this is not enough to call it a win, and it is not claimed as one. A rule of one line, "routine alerts last, then rule level", reaches <!--=auroc.routine-->97.6%<!--/-->, and rarity alone reaches <!--=auroc.rarity-->96.6%<!--/-->. The score of the bank without machines is no better than guessing here (<!--=auroc.asitwas-->53.1%<!--/-->).

## 5.11 False alarms and speed

**False alarms on ordinary web traffic.** All <!--=wcp.n-->1,040,242<!--/--> recorded requests of the WAF Comparison Project [20] were given to the four payload rules once.

<!--=table.wcp-->
| Rule | False alarms | Per 10,000 requests | 95% interval, by website |
|---|---|---|---|
| SQL injection | 4,240 | 40.8 | 24.6 to 60.8 |
| Command injection | 71 | 0.7 | 0.2 to 1.3 |
| Path traversal | 141 | 1.4 | 0.6 to 2.1 |
| Scanner name | 0 | 0.0 | none seen |
| At least one | 4,452 | 42.8 | 26.3 to 62.8 |
<!--/-->

About <!--=wcp-->43<!--/--> false alarms per 10,000 requests (<!--=wcp.ci-->26 to 63<!--/-->) is too many for a busy site. Most come from one pattern, a text ending in two hyphens, in a privacy code of advertising services. On values from forms and JSON bodies the rate would be <!--=wcp.bodies-->684<!--/--> per 10,000; the rules must not be used on request bodies, and the demo bank does not send them.

After this result the SQL rule was changed to leave out this one code. **The effect of the change is not measured.** The number above belongs to the rule before it, and the same data can no longer test a change that it caused.

**Speed.** One computer with 12 logical processors ran sender, server and database.

<!--=table.load-->
| Traffic | Senders | Events per second | Median ms | p95 ms |
|---|---:|---:|---:|---:|
| lab mix | 1 | 41 (41 to 41) | 14.8 | 78.3 |
| lab mix | 4 | 58 (58 to 58) | 46.6 | 209.7 |
| lab mix | 16 | 56 (55 to 56) | 209.9 | 911.7 |
| ordinary only | 1 | 61 (61 to 62) | 14.4 | 29.1 |
| ordinary only | 4 | 84 (82 to 85) | 44.3 | 80.1 |
| ordinary only | 16 | 76 (75 to 78) | 204.2 | 286.4 |
<!--/-->

In the lab mix, which contains far more attacks than a bank would see, one sender reaches <!--=load.1-->41<!--/--> events per second and four reach <!--=load.4-->58<!--/-->. More senders bring nothing, because grouping and the audit log work one at a time. This is enough for a demonstration and not for a large bank. The block list adds about <!--=load.check-->0.7<!--/--> ms to a request.

## 5.12 Live attacks on the demo bank

Real requests were sent to the demo bank in an isolated virtual machine. **The demo bank is a deliberately weak target by the same author.** One counted run for each campaign, without ordinary traffic, so nothing is said about false alarms. The figures are from `attacks/results/live_p7.md`.

| Campaign | Steps found before the new rules | Steps found now | Alerts now | Incidents now |
|---|---:|---:|---:|---:|
| C1 Account takeover | 3 of 6 | 3 of 6 | 9 | 1 |
| C3 Password spraying | 1 of 2 | 1 of 2 | 97 | 1 |
| C5 Impossible travel | 0 of 4 | 1 of 4 | 1 | 1 |
| C6 Insider | 0 of 3 | 2 of 3 | 2 | 1 |

The held-out campaigns C2 and C4 were run live only once before the new rules and not again, because their final run was used. The runs show that the chain from a real request to one incident works. With the bank's block list switched on, 28 of 81 requests of the password spraying were refused: it slowed the attack and did not stop it.

## 5.13 Repeating the experiments

`scripts/reproduce.py` runs the experiments again and compares every value with the stored results. It leaves out the final runs (C2 and C4, H1 to H6, the test split, web traffic, AIT-ADS), because a second run would not be a fair test. For these it only calculates the tables again from the stored single results.

The full repeat on 30 December 2026 with the final code gave the stored results in every part except one: the *choice of the correlation settings*. That choice was made before one detection rule was corrected and was not made again, so its stored values belong to the older rule. With the corrected rule all values are slightly lower, two shared weak entities are still the best choice, and windows of 48 and 72 hours are practically equal, as they were before. The settings were not changed.

The repeat includes the two small rule changes made after the evaluation. They change nothing in the development data. This says nothing about their effect on real traffic.
