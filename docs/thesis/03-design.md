# 3 Design

## 3.1 Requirements

| ID | Requirement |
|---|---|
| R1 | Receive events of a banking application with authentication, and lose none silently |
| R2 | Detect known kinds of attack with rules that explain themselves |
| R3 | Group alerts of one attack into one incident and show its steps (RQ1) |
| R4 | Accumulate risk for each entity and open a ticket for slow attacks (RQ2) |
| R5 | Block an address only on solid evidence, and never an address that many customers share |
| R6 | Let analysts work on incidents, with roles, a second login factor and a complete record |
| R7 | Notice changes to the audit log |
| R8 | Keep working in a defined way when a part fails |
| R9 | Make every reported result repeatable |

Appendix A shows for each requirement the code, the tests and the evidence.

## 3.2 Overview

![Figure 1: The way of an event through BankShield. The lab replaces the bank when results are measured.](architecture.svg)

The way of an event is short: the bank sends it with a service token; the server stores it, runs the rules, groups the alerts, updates the risk, and only then answers. Everything happens in one process and one database. This keeps the system easy to understand and to repeat, at the cost of speed (Section 5.11).

## 3.3 Events

An event holds a time, a source, a type, a user name, a source address, a resource, a severity and free metadata such as the amount of a transfer. It contains only what an ordinary application log would know. In particular, it never says that something was an attack: reading another customer's account looks the same as reading one's own. Otherwise the ground truth would leak into the detection.

An attacker chooses much of the text in an event. The design therefore treats it as untrusted: sizes and depths are limited, values that no client should send are refused and not repaired, a date far in the future is replaced by the time of arrival, and the console shows invisible characters.

## 3.4 Detection rules

The rules are fixed and readable. Before the payload rules look at a text, it is normalised (URL and HTML encoding, comments inside words, and similar), but the raw text is checked first, so that normalisation can add detections and never hide one.

| Group | Rule fires when | Tactic, technique |
|---|---|---|
| Login | 5 wrong passwords for one user or from one address in 2 minutes | Credential access, T1110 |
| Login | One address fails for 5 or more users in 24 hours (spraying), or one user is tried from 5 or more addresses | Credential access, T1110.003, T1110 |
| Login | Two logins of one user more than 500 km apart that would need more than 900 km/h | Initial access, T1078 |
| Payload | SQL injection, command injection, path traversal, scanner name in the text | T1190, T1059, T1005, T1595 |
| Web | Request for a sensitive file name after 5 or more requests in 3 minutes | Reconnaissance, T1595.003 |
| Access | Refused request to administration or audit pages | Privilege escalation, T1548 |
| Money | One transfer of 10,000 or more, or 4 transfers in 60 seconds | Impact, T1657 |
| Money | 3 transfers of 8,000 to 9,999 in 24 hours (structuring); 5 senders of 1,000 or more to one account (mule) | Impact, T1657 |
| Staff | 2,000 records in 24 hours or 30 different resources in 1 hour | Collection, T1530 |

Each alert has a score from 0 to 100 with four visible parts: severity (up to 40), confidence (up to 25), the resource (up to 20) and the role of the user (up to 15). From 60 an alert goes into an incident.

## 3.5 Correlation, version 1

**Entities and links.** Each alert has the user, source address, session and accounts of its event. Two alerts are linked if they share an entity and no more than 72 hours of silence lie between them. Every link is stored with its reason.

**Strong and weak evidence.** Sharing an entity does not always mean sharing an attacker. A strong link groups alerts. A weak link only marks them as related.

| Shared entity | Evidence |
|---|---|
| Same event, session or sending account | Strong |
| User who is logged in | Strong |
| User name typed in a failed login | Weak, because anybody can type a name |
| Source address | Strong, unless 5 or more users logged in from it (an office, a mobile carrier) |
| Receiving account | Weak, because it can be a shop; strong if the rule is about this account |

Two incidents that share two different weak entities are merged.

**Order of tactics.** Reconnaissance may lead to anything, but nothing leads back to it; after impact only impact or exfiltration may follow. Alerts in an implausible order are shown as related and not grouped. The idea comes from Wilkens et al. [4]; the table is ours.

**Protection of the analyst's work.** Closed incidents are never reopened. Two incidents on which people already work are not merged. A merged incident is kept and points to the other one. An incident covers at most 30 days. If the correlation fails, the alert gets an incident of its own, so that a fault never hides an alert.

The 72 hours and the two weak entities were chosen on development attacks (seeds 1 to 5) and then frozen.

## 3.6 Correlation, version 2

The evaluation of version 1 (Section 5.4) showed five weak points. Version 2 was designed for them. Version 1 stays unchanged beside it, so that its results still describe existing code.

| Weak point of version 1 | Rule of version 2 |
|---|---|
| An intruder and the owner use the same account, and their alerts are joined | The address where a user was first seen logged in is the *usual address*. Alerts from it and from other addresses are two identities |
| Customers who paid two collecting accounts join both cases | In a mule alert only the collecting account is strong evidence |
| A password spray from many addresses is split | Two spraying addresses belong together if they tried 2 or more of the same users within 72 hours |
| Nothing links a theft with the mule who sends the money on | If money arrives in an account with an alert, and the account then sends money with an alert, both belong together. A shop or exchange that many accounts pay links nobody |
| An unusual order of steps splits an attack | The order is shown, but no longer decides |

## 3.7 Accumulated risk

In the lab, every alert already has a score of 60 or more and opens a ticket by itself. The slow attacks that are missed raise *no* alert. Adding up alerts can therefore not find them. The design needs small signals that never alert alone:

| Evidence | Points | Counts for |
|---|---:|---|
| Alert | its score | What the rule is about: user, address or account |
| Refused access | 30 | User, address |
| Transfer of 8,000 to 9,999 | 30 | User |
| Transfer from 5,000 | 20 | User |
| Login from a new address | 20 | User |
| Failed login | 10 | User, address |
| First transfer of 1,000 or more from a new sender | 10 | Receiving account |

The points are three plain levels and were not fitted. The sum of an entity fades by half every 14 days. It grows by a quarter for each further tactic, up to three, and by 10 points for each further tactic that the incident shows on other entities. At 70 points a ticket opens, at 140 the incident becomes critical.

The same half-life for all points has a practical advantage: one row for each entity is enough, no history is read again, and events that arrive late give the same result.

## 3.8 Blocking

At 140 points an address is blocked for two hours, but only if at least two different events raised alerts for it. Weak signals alone never block. An address that 5 or more people used while logged in within 30 days is not blocked automatically, because it is probably an office or a carrier; a person decides. Rules about a person never count against the address, because it may be the customer's own.

BankShield's list protects BankShield itself. The demo bank can fetch the list and refuse these addresses as well. This is off by default.

## 3.9 Machines, for alerts of network tools

Bank events name users and accounts. Alerts of network tools name machines. An option adds the machine as an entity with a window of 1 hour, and treats a rule that fired 5 times on the machine within 24 hours as *routine* there: such an alert links only to its own kind and adds no risk. The option was developed on two scenarios of a public dataset and is off for the bank.

## 3.10 Behaviour on failure

Access and changes fail closed, traffic of unknown clients fails open, and events are never lost silently. For example, a rule that crashes does not stop the other rules and raises an alert about itself; a blocked address stays blocked while the database is down; and an action whose audit record cannot be written is not done. The full table is in `docs/12-failure-policy.md`.

## 3.11 Threat model

The platform is a target itself. A STRIDE analysis lists for seven parts of the system what an attacker could try, what stops it, which test shows this, and what is open (`docs/14-threat-model.md`). A test checks that every named test exists.
