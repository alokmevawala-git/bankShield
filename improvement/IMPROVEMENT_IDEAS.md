# Ideas to improve BankShield (online search, 2026-12-28)

The user chooses. Done on 2026-12-28: numbers 1, 2 and 3. The rest is not decided or built.
**[verify]** = seen only in a secondary source or a summary; check the original before citing it.

The biggest weakness for a jury is still that one person wrote the attacks and the rules. So ideas that bring in **data from other people** come first.

## Ranking

| # | Idea | What it adds | Data or download | Size |
|---|---|---|---|---|
| 1 (done) | Teach the grouping about machines, then test it on AIT-ADS | First result on attacks we did not write (RQ1). A first try shows the rules need the machine first: [AIT_ADS_FIT.md](AIT_ADS_FIT.md) | Already here | Medium |
| 2 (done) | Test the accumulated risk on AIT-ADS | AUROC 98.9% against 89.0% for the published method, better on 5 of 6, **not significant** (p 0.094); a simple rule reaches 97.6%: [AIT_ADS_RISK.md](AIT_ADS_RISK.md) | Already here | Medium |
| 3 (done) | Measure false alarms on public ordinary web traffic | Closes G18 and G21: our ordinary samples are 122 texts by the author; this set has 1,040,242 requests | 1.2 GB | Small |
| 4 | Follow RBI's new rules for mule accounts | Turns a mule alert into a real bank process: hold, notice, explanation, decision, release | None | Large |
| 5 | Tag rules and incidents with MITRE's fraud framework (F3) | A bank vocabulary next to ATT&CK, which has no words for mules or structuring | Small file | Small |
| 6 | Test the mule rules on AMLworld | Money-flow patterns by IBM researchers instead of ours | About 0.5 GB [verify] | Medium |
| 7 | Order incidents by "what to look at first" and measure it | Shows if an analyst with little time sees the real attacks first | None | Small |
| 8 | Small test with people | Can somebody else reconstruct the attack with our graph? No similar student project we saw did this | 3 to 6 people | Small |
| 9 | Compare with OWASP CRS (RQ3, X1) | A known tool as yardstick for the payload rules | ModSecurity in the VM | Medium |
| 10 | Export the rules in Sigma format | Industry format, also for "N failures, then a login" | None | Small |
| 11 | Check login rules on the public login dataset | False alarms of the login rules on 31 million logins | 1.1 GB | Medium |

**Suggested order:** 3, 1, 2 (all done), then 5, 4. Number 3 is small and independent, so it can go first. The first three answer the "same author" criticism, 5 is cheap, 4 is the most bank-specific feature.

## Details

### 2. Accumulated risk against a published method
**Done on 2026-12-28**, result in [AIT_ADS_RISK.md](AIT_ADS_RISK.md). The notes below were written before.

"Can Risk-Based Alerting Mitigate Cybersecurity Alert Fatigue?" (Uetz et al., [arXiv 2609.02465](https://arxiv.org/abs/2609.02465), September 2026, submitted to USENIX Security '27) calls itself the first systematic evaluation of risk-based alerting. We read the full text.
- Tested ideas: many alerts on one machine or address (*accumulation*), many **different** alerts (*variety*), rare alerts, rule level, irregular alerts. The first two and the rule level work clearly better than chance; rare and irregular do not.
- All combined: AUROC 0.92 on average over eight datasets, against 0.72 for severity alone.
- It uses AIT-ADS, but **only** the scenario `russellmitchell`, and calls AIT-ADS the only existing alert dataset that met its needs. The other seven scenarios would be new.
- For us: compare our score with severity, plain count and *variety* on the same data, with AUROC over all limits instead of one limit. Our own finding G38 (a simple count is almost as good) fits the paper. Our score has no entity "machine", which the paper needs for host alerts.

### 3. Ordinary web traffic
[WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (open-appsec): 1,040,242 legitimate requests recorded on 185 real websites in 12 categories, Apache 2.0 for this part. `legitimate.zip` is 1.2 GB. It also has 73,924 attack texts; part of them may overlap with our public corpus, so check before use.
- Use: run the frozen payload rules once and report false alarms per 10,000 requests. No tuning afterwards on the same part; if rules are changed, split by website first.
- Limits: websites, not bank interfaces; made by a company that sells such a product.

### 4. RBI rules for mule accounts
RBI issued final directions on 27 November 2026 after a Supreme Court order of 4 August 2026, in force from 1 July 2027 ([summary by a law firm](https://corporate.cyrilamarchandblogs.com/2026/12/fig-paper-no-63-preventing-cyber-enabled-financial-frauds-rbis-standard-operating-procedure-on-suspected-money-mule-accounts/)). **[verify]** in RBI's own text, which we did not read.
- Reported steps: hold on the suspicious amount rather than the whole account; notice with reasons; 7 days for the customer to explain; 7 days for the decision (release, or report to the police portal); the hold ends on day 31 without an instruction.
- For us: the mule alert exists already. New would be a hold with these timers, the decision by an analyst, and a record of each step in the tamper-evident log. The bank side would be the demo bank. The numbers of the September draft differ, so do not mix them.
- RBI's own tool MuleHunter.AI was live in 26 banks in March 2026 ([PIB](https://www.pib.gov.in/PressReleasePage.aspx?PRID=2244478&reg=48&lang=2)). A good argument why the mule case matters.

### 5. MITRE Fight Fraud Framework (F3)
Published in April 2026 by MITRE's Center for Threat-Informed Defense, version 1.3 of November 2026, Apache 2.0, as STIX, JSON and Excel ([repository](https://github.com/center-for-threat-informed-defense/fight-fraud-framework)). Adds the tactics *Positioning* (FA0001) and *Monetization* (FA0002) to those of ATT&CK.
- Candidates: F1006 Account Takeover, F1006.003 Password Reset, F1005.003 Add Beneficiary, F1047 Transfer of Funds, F1045 Structuring, F1049 Use Money Mule, F1033 Insider Access Abuse. Check each in the file before use; version 1.3 is marked as a draft in its change log.
- Risk: tactics take part in grouping in version 1. So add F3 as an extra tag only and leave the ATT&CK tactic alone, or old results change.

### 6. AMLworld
Synthetic bank transfers by IBM ([NeurIPS 2023 paper](https://proceedings.neurips.cc/paper_files/paper/2023/file/5f38404edff6f3f642d6fa5892479c42-Paper-Datasets_and_Benchmarks.pdf)). The small set has 5 million transfers in 10 days, 515,000 accounts, 3,600 laundering transfers (1 in 981), with eight patterns such as fan-in and scatter-gather. Licence: Community Data License Agreement.
- Fair use: only patterns our rules claim to see (fan-in, structuring). Expect many false alarms; G28 says our rule cannot tell a mule from a shop. That would be an honest and useful number.
- Not SAML-D: 9.5 million transfers, but reported as non-commercial licence **[verify]**, and it adds little.

### 7. Order of incidents
Microsoft describes how Defender orders incidents ([arXiv 2607.16963](https://arxiv.org/abs/2607.16963), July 2026): each piece of evidence counts more if it is rare, repeats count less and less, and the parts of the score are shown as the reason. Measured as "how many of the first 5, 10, 20 are right". We could add the same measure to the lab, against sorting by time, severity and number of alerts.

### 8. Test with people
Published examples are small: 6 analysts reconstructing an attack from a graph ([arXiv 2408.09888](https://arxiv.org/abs/2408.09888)). Possible design: 3 to 6 classmates, two incidents, with and without the graph; note right answers and time, plus the ten standard questions of the System Usability Scale. Ask the guide first if the university needs an approval.

### 11. Login dataset
[Zenodo 6782156](https://zenodo.org/records/6782156), CC BY 4.0: over 33 million login attempts to a Norwegian service, with failed logins and labels for attack addresses and account takeover (141 rows in one count **[verify]**). The authors warn that the values are artificial and addresses were assigned at random, so it can show the volume of false alarms but not whether we find takeovers.

## Looked at and not recommended
- **Text by a language model for incidents.** Attackers write part of our logs. In one study, planted instructions worked in 26.6% of cases, and still in 11.8% with the best defence ([arXiv 2605.24421](https://arxiv.org/abs/2605.24421)). A fixed template from our own data gives the same sentence without that risk.
- **A trained fraud model.** Needs real labelled data, and explaining it would take the thesis away from correlation.
- **Other alert datasets** (S-DAPT-2026, a simulated SOC set on Kaggle, SALAD): synthetic, or a label per alert without whole attacks.

## Similar projects
| Project | Closest point | What it lacks |
|---|---|---|
| [cybercorr](https://github.com/samee554/cybercorr) | Joins security events with transactions, FastAPI and React | No measurement shown, no licence |
| [NIGHTWATCH](https://github.com/danielliska/NIGHTWATCH) (MIT) | 57 Sigma rules, cases by shared entities, 89 tests | No transactions, no login on its interface, no attack graph |
| [AlertGraph](https://github.com/safamarzouk/AlertGraph-Hybrid-Attack-Correlation) | Grouping on AIT-ADS, reports BCubed 0.49 | "Development results"; no licence; not comparable one to one |
| [MiniSiem](https://github.com/BigTimeError/MiniSiem) | FastAPI, React, incidents | Three SSH rules, no measurement |

Read from their descriptions only; the code was not run. We found no published evaluation of a system that links security alerts with bank transfers. That is a gap in our search, not proof that none exists.
