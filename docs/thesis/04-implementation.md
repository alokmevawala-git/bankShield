# 4 Implementation

## 4.1 Technology

| Part | Technology | Reason |
|---|---|---|
| Server | Python 3.12, FastAPI, SQLAlchemy | Readable rules, automatic check of input, interface description included |
| Database | PostgreSQL 16 | Transactions: an action and its audit record are saved together or not at all |
| Console | React 19, Vite | Pages without page loads; attack graph and charts drawn without a chart library |
| Schema changes | Alembic, 7 migrations | Existing databases keep their incidents; the server refuses an outdated database |
| Lab and evaluation | Python, in-memory SQLite | Runs the same engine without a server, thousands of events per run |
| Setup | PowerShell and Bash scripts | One clone and one script; no containers |

The code is in one repository. The names in this chapter are paths in it.

## 4.2 Server

`backend/app` has one folder for each task.

| Folder | Content |
|---|---|
| `api/v1` | Interfaces for events, alerts, incidents, risk, blocks, audit log, metrics, lab results |
| `detection` | Normaliser, one file per group of rules, ATT&CK tag of each rule, engine |
| `correlation` | Entities and evidence, order of tactics, engine, banking additions of version 2 |
| `risk` | Weak signals, scoring model, limits, engine |
| `auth` | Sessions, one-time codes, limits on attempts |
| `audit` | Hash chain, signatures, check, automatic monitor |
| `core` | Configuration, database, middleware for the block list and size limits |

**Receiving an event.** `POST /api/v1/events` accepts a request only with the service token. The token is a separate secret and not a user login, so that an analyst cannot send invented events. The limits are 64 KB for each request and, for each sender, 100 events per second on average.

**Analysis.** The rules run one after another. If a rule crashes, the event is marked, an alert `ANALYSIS_INCOMPLETE` appears, and the event is checked again at the next start. If the database disappears between storing and analysing, a background thread finishes the work later.

**Correlation.** A lock on the database makes sure that only one alert is grouped at a time, so that two alerts arriving together cannot open two incidents. Entities, members and links have their own tables; every link has a reason that the console shows.

**Risk.** One row per entity holds the sum and the time of the last change. A new contribution first fades the old sum and then adds the points. Contributions are also stored one by one, so that an analyst sees where a score comes from.

**Block list.** The middleware checks each request against a list in memory, so no database query is needed. The list is also stored in the database and loaded at the start; without it the server does not start.

## 4.3 Login and roles

There are three roles in the console: analyst, manager and administrator. Only managers and administrators may resolve or close incidents, release addresses, and read the audit log.

Every account needs a second factor: a six-digit code from a phone app, calculated from a shared key and the time as in RFC 6238 [30]. The first login shows the key as a QR code. An access token is valid for 15 minutes and lives only in the memory of the page. A refresh token works once; if a used one comes back, somebody has copied it, and the whole session ends.

## 4.4 Audit log

Each row holds a SHA-256 hash of its own columns and the hash of the row before it. After each commit, a line signed with Ed25519 is added to a file outside the database: which rows were written, and the hash of the last one. A change in the database breaks the chain; a chain that was calculated again no longer fits the signatures. The server checks the whole log every 10 minutes and warns managers on every page of the console.

The log is therefore *tamper-evident*, not unchangeable. Somebody who controls the server and the signing key can still forge it.

## 4.5 Console

| Page | Purpose |
|---|---|
| Overview | Most urgent incidents first, live charts, entities with the highest risk |
| Incidents | The attack as a graph and a timeline, notes, status, the verdict "real attack" or "false alarm" |
| Alerts, Events | Single alerts with the parts of their score, and the raw events |
| Blocked addresses | Block, release, check an address |
| Audit log | The log and the result of its check |
| Compliance | Which controls of three frameworks are supported, partly supported or not met |
| Lab results | The result files of Chapter 5 |

The console shows event text only as text and never as HTML.

## 4.6 Demo bank

`demobank` is a small, separate bank with its own database and its own database user. It has 60 invented customers and six documented weaknesses, among them SQL injection, path traversal, reading other people's accounts and login without a limit. One switch turns all of them off. The bank reports each request to BankShield as an event, in the background and in order, and keeps up to 10,000 events in memory if BankShield is down.

**The demo bank is weak on purpose.** It refuses to listen on public addresses, its path traversal can only reach planted files, and it was attacked only inside an isolated virtual machine.

## 4.7 Event-level lab

`lab` builds a stream of events from three parts: attack campaigns written as YAML files, ordinary behaviour of 60 customers and of staff, and ordinary texts that look suspicious. A simulated clock gives the events their times, so an attack over weeks runs in seconds. Three speeds are used: *fast* (minutes), *normal* (24 times slower) and *low-and-slow* (720 times slower). Each event has a label outside the event. The same seed always gives the same stream.

All addresses come from the ranges reserved for documentation [29], so that no real machine is named.

**The lab produces events. It sends nothing to a bank and attacks nothing.**

## 4.8 Quality

The project has automatic tests for the server, the lab, the evaluation, the demo bank, the attack scripts and the console. They run at every push together with scans for unsafe code and for libraries with known flaws. Tests of the server run in a separate schema of the database and cannot touch real data. The number of tests at the time of submission is in Appendix A.

After the evaluation the whole project was reviewed once more. The review found no serious fault. It did find ordinary ones, for example an automatic block that shortened a longer block by a person, and a document that explained the risk score with a formula that was never built. They are listed in `improvement/PROJECT_REVIEW.md`.
