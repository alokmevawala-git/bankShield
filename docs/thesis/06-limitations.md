# 6 Limitations and threats to validity

## 6.1 The author wrote both sides

This is the most important limit. The same person wrote the attacks of the lab, the rules, the correlation and the weak signals. Held-out attacks reduce the problem but do not remove it, because their author knew the system. The size of the effect can be seen where it could be measured: the payload rules found <!--=test.author-->96.2%<!--/--> of the author's own attack texts in the test split, but <!--=test.public-->61.8%<!--/--> of those from public collections.

The large gain of version 2 (<!--=v2.new.v1-->+27.2<!--/--> points) rests entirely on attacks by this author. It should be confirmed on attacks written by somebody else before it is used as an argument.

## 6.2 The lab is not a bank

- The lab generates events. Nothing is attacked, and no real bank application is involved.
- Ordinary behaviour is a simple statistical model of 60 customers. Real customers travel, change devices and pay large bills more often. The rate of false tickets in a real bank will be different and probably higher.
- Seeds change times, addresses, victims and amounts. The attacks themselves stay the same. Intervals and p values describe this generator only.
- Impossible travel uses invented places for the documentation addresses. It shows that the logic works, not how accurate it is with real location data, travellers or private networks.
- The live attacks used a demo bank that is weak on purpose, one run for each setting, and no ordinary traffic.

## 6.3 Limits of the measures

- An attack is "found" when one alert or ticket belongs to it. That can be a late or unimportant step.
- BCubed treats every alert alike. An analyst does not.
- The reduction from alerts to incidents was counted. Whether analysts really work faster or decide better was not studied; there was no test with users.
- The settings of correlation and risk were chosen before a later correction of one rule and were not chosen again.
- The statistical tests of the main results were planned after the first intervals had been seen. They confirm these results and are not independent of them.

## 6.4 Data by other people

- **Web traffic:** the requests come from websites and not from bank interfaces. The publisher sells a product of this kind, and "ordinary" is the publisher's word. The set says nothing about missed attacks. The SQL rule was changed afterwards and the effect is not measured.
- **AIT-ADS:** six runs of one attack plan are not six independent proofs. A company network is not a bank. The machine option was developed on two runs of the same dataset, so it was made for data of this kind. The two results use it, and it is off for the bank.
- **Order of alerts:** the published method ran without one of its five parts and only with the past. The result is not statistically significant.
- **Payload texts:** the labels of the public texts are those of their sources; about 4 of 48 inspected ones looked doubtful. All ordinary texts were written by the author. While the rules were built, the author read the file from which the own texts were made, and some of these later were in the test split.

## 6.5 Limits of detection

- Somebody who knows the limits and has patience is missed often. Under the limits and slowly, alerts alone find <!--=adaptive.under.alerts.low-and-slow-->20%<!--/--> of the attacks and accumulated risk <!--=adaptive.under.risk.low-and-slow-->40%<!--/-->.
- Spraying from many addresses with few users for each is mostly missed at low speed.
- The mule rule cannot tell a mule from a school or a landlord who receives payments from many customers.
- Text that has to be *executed* to be understood, for example shell variables and wildcards, is not recognised.
- An attacker who changes address, user and account between all steps leaves nothing to link.
- Version 2 takes the first person seen on an account for its owner. If that is the intruder, the usual address is wrong.
- Anybody can raise another user's score by typing that name in failed logins. This can open a ticket, but never blocks.

## 6.6 Limits of the platform

- One server process. The block list and all counters live in its memory.
- About <!--=load.1-->41<!--/--> to <!--=load.4-->58<!--/--> analysed events per second on the test computer. The limit for senders is higher than this and does not protect against overload.
- No encryption of the connection. This is acceptable only on one computer or an isolated network.
- Database, signing key and signature file are on the same machine. Somebody who controls it can forge the audit log.
- A blocked address is refused by the bank only if this is switched on, some seconds late, and only by address. An attacker with five accounts can make an address look shared and avoid the automatic block.
- Two requirements of PCI DSS 4.0.1 on sessions and lockouts (8.2.8 and 8.3.4) are not met on purpose, to keep demonstrations simple. The standard was read in a copy hosted by a university, not at the PCI council itself.
- Two libraries have known flaws for which no correction exists. Neither can be reached in the way they are used here.

## 6.7 What was not done

- RQ3, the comparison with the OWASP Core Rule Set.
- A study with analysts.
- A test on traffic of a real bank.
- Detection by machine learning.
