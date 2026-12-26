# 12 - Failure Policy (fail open or fail closed)

What BankShield does when a part of it breaks. *Fail closed* means refuse; *fail open* means let it through.
The rule behind every choice: access and changes fail closed, traffic of unknown clients fails open, and events are never lost silently.

| What breaks | Behaviour | Why |
|---|---|---|
| One detection rule, or the risk engine, crashes on an event | The other rules still run. The event is stored and marked `failed`, and an `ANALYSIS_INCOMPLETE` alert appears in the console (one open alert per rule). It is checked again at the next start, and the alert closes itself when that works | An attacker who finds an input that crashes a rule must not switch off the others, and must not stay unnoticed |
| Correlation crashes | The alert gets an incident of its own | An alert must never be hidden |
| Database down: login, tokens, every page and action | **Closed**: HTTP 503. A valid token is not enough, because the account may have been disabled | Nobody gets in and nothing is done without a check and a record |
| Database down: block list, known attacker | **Closed**: the last known list stays in force. Blocks that have an end still end on time | The list is kept in memory |
| Database down: block list, unknown client | **Open**: passes the block check (and then gets 503 wherever the database is needed) | Blocking everyone would turn a database failure into an outage, which an attacker could cause on purpose |
| Database down: a new event | 503, not stored. The demo bank keeps it (up to 10,000) and sends it again, in order | Nothing is lost and nothing is counted twice |
| Database goes away while an event is saved | 500. It is not known whether it was stored, so the sender does not repeat it | A repeated event could raise a false alert. At most one event per sender is lost |
| Database goes away while a stored event is analysed | 201 with `"analysis": "incomplete"`. A background thread finishes it when the database is back | The event is safe, so the sender must not repeat it |
| Database down when the server starts | **Closed**: the server does not start | Without the block list it would let known attackers in |
| The audit record cannot be written | The status change, block, release or login is not done either (same transaction) | No action without its record |
| The automatic check of the audit log crashes | Reported to managers like a break. If only the database is down, the last result stays | An attacker who can make the check crash must not stay unnoticed |
| The signature file of the audit log cannot be written | **Open**: the action is done, the rows stay unsigned and the check reports them | See `docs/06`, Tamper Evidence |
| BankShield is down | The bank keeps working; events wait in its memory | The bank must never depend on its monitoring |
| The bank cannot get the block list (BankShield down, error, unreadable answer), known attacker | **Closed**: the last list stays in force, and blocks still end on time. One warning is logged, and the bank's `/health` shows `"current": false` | Stopping BankShield must not free an attacker |
| The same, unknown client | **Open**: is served | The bank must never depend on its monitoring |

`GET /health` answers 503 while the database is unreachable. It does not show crashed rules, because anyone can read it and an attacker
would learn that the crash worked.

The two lines about the bank's block list apply only if `DEMOBANK_BLOCKLIST=true` (`docs/11`, Blocking at the bank).

## Limits
- The bank's waiting events are in memory: a restart of the bank during an outage loses them.
- The bank's copy of the block list is in memory too: a bank that starts while BankShield is down has no list and serves everyone.
- While BankShield is down, the bank learns of no new block and no release. A block without an end then stays.
- An event on which a rule crashed is checked again only at the next start, because the same code would crash again. If other alerts of
  that event were already counted, the late alert gets an incident but adds no points to the entity risk.
- Made for one server process per database: the block list, the counters and the list of unfinished events live in its memory (G11). With several processes, a new block would reach the others after up to 30 seconds, and limits would count per process. A restart loses no block, because the list is also in the database.
- A database that accepts connections but never answers a query still makes requests wait. Only connecting has a time limit (3 s).
- On Windows a refused connection takes about 2 s, so a 503 takes 2 to 4 s there.
- Cost of keeping track of unfinished events: about 2.5 ms per event (17.5 to 20 ms, 400 events, one client, development computer).

## Tests
`backend/tests/test_failures.py`. One test cuts the database off at every single save of an analysis, lets it recover, and compares
alerts, incidents, risk and blocks with an undisturbed run. The bank's side: `demobank/tests/test_blocklist.py`.
