# 2 Related work

## 2.1 Too many alerts

Alahmadi et al. asked practitioners in security operations centres about false alarms, first in a survey (20 people) and then in interviews (21 people) [1]. The participants confirmed high false positive rates. An important detail is that most of these alarms are *benign triggers*: the alarm is technically right, but a legitimate activity explains it. The authors ask for studies that keep these kinds of false alarms apart. A recent survey of 119 publications on alert screening finds gaps in operational validation, robustness against attackers, transfer between environments, and evaluation practice [8]. These gaps shaped the evaluation in Chapter 5.

## 2.2 Alert correlation

Valeur et al. describe correlation not as one step but as a process of several components, each with its own goal, and measure how much each component contributes on several datasets [2]. Two of their points are used here: parts of the engine are switched off one at a time, and results depend on the data.

Haas and Fischer group alerts with graphs. Their method GAC isolates attacks, recognises the scenario, and joins several stages of an attack, also when they are distributed over many sources [3]. SAGE learns attack graphs from alerts without prior expert knowledge; on alerts of a student penetration testing competition it compressed over 330,000 alerts into 93 graphs [5]. NoDoze ranks alerts by building a graph of causes and effects and scoring how unusual its edges are in the history of the enterprise [6]. Eckhoff et al. build groups of alerts within time windows as graphs and compare new groups with known incidents. They also note a known limit of grouping by time alone: it has problems with attacks at the same time [7]. Section 5.9 meets this limit in practice.

**Closest to the first version of our engine** is the work of Wilkens et al. [4]. They assign possible attack stages to alerts, and keep only connections that are valid transitions of a kill chain, that is, an ordered list of attack stages. On a public dataset, up to 446,458 alerts became 700 scenario graphs. BankShield takes the idea of checking the order of tactics, but at the level of bank events instead of network zones. The evaluation shows that in our setting this check brings nothing and does harm when an attacker works in another order (Section 5.5). This is a result about our table of transitions and our attacks, not about theirs.

Commercial products group alerts as well. Microsoft Defender merges incidents with common elements, but does not reopen closed ones and does not merge incidents that are assigned to different people [11]. Google Security Operations groups alerts with common entities within a time frame and by default leaves closed cases closed [12]. BankShield follows these rules, because they protect work that a person has already done.

## 2.3 Risk-based alerting

In Splunk Enterprise Security, events with a low risk score are collected in a risk index, and one *risk notable* appears when the events of one object together meet a criterion [10]. One of the standard rules fires when the sum for an object exceeds 100 within 24 hours. The product documentation describes how it works, not how well.

Uetz et al. published the first systematic evaluation in 2026 [9]. They turn risk-based alerting into a question of order: do the alerts of an attack stand above the others? Five assumptions about risk are written as separate modules (rule level, accumulation, variety, rarity, aperiodicity) and tested on eight datasets. The best combinations reach a mean AUROC of 0.92, against 0.72 for ordering by severity. This is the published method with which our score is compared in Section 5.10.

The present work differs in three ways. The entities are those of a bank (user, address, account), the score decides at once when an event arrives, without looking ahead, and the outcome is measured as attacks found and false tickets as well as order.

## 2.4 Data for evaluation

Public datasets for intrusion detection have known faults. Engelen et al. examined the widely used CICIDS2017 and found problems in how it was created and labelled [16]. For steps of one attack, few datasets exist. Landauer et al. published AIT-ADS for this purpose: alerts of three detection systems during eight runs of an attack with several steps [14], based on log data from a simulated company network [15]. It is used in Sections 5.9 and 5.10.

No public dataset was found that contains both security events and transfers of a bank with labels for attacks of several steps. This is the reason for the lab of this thesis, and also its greatest weakness (Chapter 6).

For web payloads there are public collections [22, 23] and the tests of the OWASP Core Rule Set [21]. For ordinary traffic, the WAF Comparison Project publishes requests recorded from real websites [20].

## 2.5 Attack model and standards

MITRE ATT&CK describes *tactics*, the goal of an attacker's step, and *techniques*, the way to reach it [13]. Every rule in BankShield carries one tactic and one technique. The OWASP API Security Top 10 names the risks of interfaces, first of all reading objects of other users [24]; the demo bank contains this weakness on purpose.

Three frameworks were read for the compliance page of the console: NIST CSF 2.0 [25], PCI DSS 4.0.1 [26] and the directions of the Reserve Bank of India for commercial banks of 2026 [27]. The mapping shows which controls the platform supports, supports partly, or does not meet. It is no claim of compliance.

## 2.6 Audit logs

An audit log is only useful if a change can be noticed. A common way is to chain the rows with hashes. A chain alone is not enough, because whoever can write to the database can calculate it again; something has to be kept outside. Canciani et al. describe data structures with which an external auditor can check a history without prior knowledge of it [28]. BankShield uses a simpler form: a hash chain, and a signature for each commit in a file outside the database.

## 2.7 The gap

| Aspect | Usual in the work above | This thesis |
|---|---|---|
| Entities | Hosts and network addresses | Users, addresses, sessions, and sending and receiving accounts |
| Last step of an attack | Data theft, control of a machine | Transfer of money, mule accounts |
| Attackers who know the limits | Named as a gap by the survey [8] | Measured |
