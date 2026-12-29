# Appendix B: Architecture decision records

Short records of the decisions that shaped the system. The full list with dates is in `improvement/PROGRESS.md`, section 7.

## 1. No containers, one script (2026-12-26)

**Context.** The platform must run on a Windows computer and in a fresh Ubuntu machine.
**Decision.** Setup scripts for both, with a private database cluster in the project folder.
**Price.** The port of the database is fixed, so only one copy can run at a time.

## 2. A lab of events is the source of the numbers (2026-12-26)

**Context.** Experiments must be repeatable, and no interface of a real bank was available.
**Decision.** The lab generates labelled events with a simulated clock. Live attacks only show that the whole chain works.
**Price.** The results describe the generator. The author wrote both the attacks and the rules.

## 3. The vulnerable bank is a separate program (2026-12-26)

**Context.** Live attacks need a target, and it must not endanger the monitoring data.
**Decision.** An own program, database and database user. Attacks only inside an isolated virtual machine.
**Price.** Two systems to install and maintain.

## 4. Events need a separate secret (2026-12-26)

**Context.** Anybody who can send events can invent attacks.
**Decision.** A service token, not a user login. Without a configured token every event is refused.
**Price.** One token for all senders; one per sender would be better.

## 5. Strong and weak evidence for grouping (2026-12-26)

**Context.** Many customers share one address, so an address alone must not join incidents.
**Decision.** One shared strong entity joins; weak ones only count together. Closed incidents are never opened again, and two incidents that people already work on are never merged.
**Price.** Attacks on one person by two criminals are joined.

## 6. Weak signals that never raise an alert (2026-12-26)

**Context.** The missed slow attacks raised no alert, so adding up alerts could not find them.
**Decision.** Unusual but harmless events add a little risk and are stored with their reason.
**Price.** Some false tickets, and anybody can raise another user's score a little.

## 7. A block needs two events with alerts (2026-12-26)

**Context.** One critical event used to block at once, also in the case of a mistake.
**Decision.** Risk of 140 and alerts from two different events. Weak signals never block. Shared addresses are spared, and an automatic block ends after two hours.
**Price.** The attacker gets at least one more request.

## 8. The application chains and signs the audit log (2026-12-27)

**Context.** A database trigger would give a valid hash also to a row that an attacker inserts.
**Decision.** The application writes the chain and signs every commit at once with Ed25519, in a file outside the database.
**Price.** Each write takes a few milliseconds longer. Whoever controls the machine and the key can still forge the log.

## 9. A written failure policy (2026-12-27)

**Context.** Each part can fail, and "refuse all" can help an attacker as much as "allow all".
**Decision.** Access and changes fail closed, unknown clients pass the block check, events are never lost silently. The table is in `docs/12-failure-policy.md`.
**Price.** During a failure an unknown attacker is not stopped, only recorded later.

## 10. Two versions of the grouping, side by side (2026-12-27)

**Context.** Version 1 was not better than grouping by address, but its final results were already recorded.
**Decision.** Version 2 is separate. Version 1 stays the default in the code for tests and experiments; the start scripts use version 2.
**Price.** Two sets of rules to maintain, and a difference between default and running system that must be explained.

## 11. Final data is used once (2026-12-26 to 2026-12-28)

**Context.** Looking at a test set again and again turns it into training data.
**Decision.** Held-out campaigns, the test split and the public data were run once, after freezing. Later changes are not measured on them.
**Price.** The effect of the last change to the SQL rule on real traffic is not known.

## 12. Machines as an option, off for the bank (2026-12-28)

**Context.** Alerts of network tools name machines and not customers.
**Decision.** A setting adds machines and sets routine alerts apart. It was chosen on two recordings and then frozen.
**Price.** One more option. Its results do not apply to the bank.
