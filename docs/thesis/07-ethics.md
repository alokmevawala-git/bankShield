# 7 Ethics

**Attacks only on own systems.** Attack scripts were run against one target: the demo bank written for this thesis, inside a virtual machine without a connection to the internet or to other machines, with a snapshot before the runs. The scripts refuse a target that is not on a private address or does not identify itself as this demo bank. No other system was tested, scanned or attacked.

**No attack in the lab.** The event-level lab writes text into event fields. It sends no packets to a target. Its addresses are from ranges reserved for documentation [29].

**No personal data of customers.** All customers, accounts, balances and passwords are invented. No bank gave data for this work.

**Public data.** The web requests of the WAF Comparison Project come from people using real websites. They stayed in a folder that is not published; this thesis reports only counts and a few general patterns, and no request is reproduced as an example. The same holds for the alerts of AIT-ADS, which come from a simulated network. Licences and sources are listed in the repository.

**Weak software in public.** The repository is public and contains an application that is vulnerable on purpose. Its documents say so at the beginning, it prints a warning at each start, it listens only on private addresses, and its weaknesses are textbook examples that help no attacker elsewhere. The payload texts are from collections that are public already.

**Consequences for people.** Automatic blocking can shut out innocent customers. The design therefore asks for alerts from two different events, spares addresses that many people share, ends every automatic block after two hours, records every decision, and leaves doubtful cases to a person. The insider rule watches employees; in a real bank its use would have to be lawful, announced and proportionate.

**Honest reporting.** Results against the design are reported next to those in favour of it. Final runs were made once. A difference that is not significant is called that.

**Use of tools.** [FILL IN: statement on the use of AI tools and other help, in the form that the college asks for.]
