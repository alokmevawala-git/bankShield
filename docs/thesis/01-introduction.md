# 1 Introduction

## 1.1 The problem

A bank watches its applications with rules. A rule fires when, for example, a password was wrong five times in two minutes, or when a request contains text that looks like SQL injection. Each time a rule fires, somebody has to decide whether it matters.

This work has two well-known difficulties. The first is volume. Practitioners in security operations centres report high rates of false alarms from their tools and describe checking them as tedious work that can lead to burnout and desensitisation [1]. The second is that a single alert shows only one step. An attack on a bank customer consists of several: somebody tries addresses of the site, guesses a password, logs in, looks around, and moves money. If each step is a separate ticket, the analyst has to put the story together by hand.

There is also an opposite difficulty. Rules look at short windows and fixed limits. An attacker who tries two passwords a day, or who splits a large transfer into parts just below the reporting limit, may never trigger a rule. Then there is no alert to group.

## 1.2 Two ideas

**Temporal correlation** links alerts that share an entity (a user, a source address, a session, an account) within a time window, so that one attack becomes one incident with its steps in order.

**Risk-based alerting** gives points to events that are suspicious but not enough for an alert. The points add up for each entity and fade with time. When the sum passes a limit, a ticket opens.

Neither idea is new. Correlation of intrusion alerts has been studied for more than twenty years [2], and risk-based alerting is a feature of commercial products [10]. What is less common is a complete, small and open system in which both work on *banking* events, where every decision can be explained, and where the benefit is measured against simple alternatives, including the cases in which it fails.

## 1.3 Research questions

- **RQ1.** Does entity-linked correlation reduce the work of the analyst (alerts per incident) without losing attacks that have several steps?
- **RQ2.** Does accumulated risk for each entity catch slow attacks that limits for single events miss?
- **RQ3 (optional).** How does the payload detection compare with the OWASP Core Rule Set [21] on the same texts?

RQ3 was planned as optional work and **was not done**. This thesis therefore makes no statement about it.

## 1.4 Contributions

1. A working platform with documented source code: detection rules, a correlation engine with strong and weak evidence, accumulated risk, an analyst console, blocking, a second login factor, and an audit log in which changes are noticed.
2. An event-level lab that generates labelled attacks with several steps at three speeds among ordinary traffic, and gives the same events again for the same seed.
3. A demo bank with documented weaknesses, which can be attacked with real requests in an isolated virtual machine.
4. An evaluation that compares each part with simple methods, switches parts off one at a time, tries attackers who know the limits, and uses data by other researchers. Results that speak against the design are reported as well: the first version of the correlation brought no measurable gain over grouping by address, and one part of it did harm.
5. One command that repeats the experiments that may be repeated and compares them with the stored results.

## 1.5 Scope

BankShield is software for one computer. It uses no real bank data and no paid services. It is not a product, was not used by a bank, and nobody has audited it. Detection by machine learning is not part of this work.

## 1.6 Structure

Chapter 2 presents related work. Chapter 3 explains the design and Chapter 4 the implementation. Chapter 5 reports the evaluation, Chapter 6 its limits, Chapter 7 the ethical rules of the work, and Chapter 8 concludes.
