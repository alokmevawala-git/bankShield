# Review of the whole project (started 2026-12-29)

State: **finished on 2026-12-29** (parts 1 and 2). What the user still has to decide is in *Open*. Every finding was reproduced, or the line and the input that cause it are named. Nothing used up (held-out attacks, test split, foreign data) was run again.

## Findings

### Serious
None found.

### Medium

| # | Where | Effect | Evidence | Status |
|---|---|---|---|---|
| M1 | `backend/app/services/ips_service.py` | An automatic block replaced a longer block set by a person: 24 hours or "no end" became 2 hours | Test failed before the fix | Fixed; an automatic block never shortens the block of a person |
| M2 | `backend/app/schemas/ips.py` | A block by hand took values that cannot work: 0 hours meant forever, -1 was recorded but blocked nobody, "not an address" was stored | Tests failed before the fix | Fixed: address checked, 1 hour to 1 year, or no end if `null` |
| M3 | `frontend/vite.config.js` | A proxy for `/api` that the console does not use. With `BIND_HOST` set, requests through it reach the backend from 127.0.0.1, which is a trusted proxy, so a client could choose its address in `X-Forwarded-For` | Tried with the old file: a caller at 127.0.0.2 was logged as 127.0.0.1 | Fixed: proxy removed |
| M4 | `deploy/windows/setup.ps1` | The first-time setup stopped in a fresh clone: Windows Application Control blocks the new `pip.exe` | Fresh clone, setup ended after 19 s with this error | Fixed with `python -m pip` (the user allowed it). The whole setup then ran in 79 s in a clean copy; start, a second start (refused), attack C1, stop and reset worked |
| M5 | `GET /incidents/{id}`, `IncidentsView.jsx` | **Every note showed "System" as its author**, also those written by people. The button "Quarantine IP" on an incident **never appeared**. The server sent neither the name nor the address | Seen in the browser: a note by `admin` was shown as "System" | Fixed on the server, with a test, and tried in the browser. Only the name is sent, never the password hash |
| M6 | `docs/05`, `docs/10`, `docs/03`, `docs/08` | The risk score of an alert was explained with five parts (with "repetition") and other limits. The code has four: severity 40, confidence 25, asset 20, actor 15. Two rules had wrong names or conditions | Compared with `risk_service.py` and the rules | Fixed, with an example that adds up (88.75) |
| M7 | `docs/02` | The steps for the VM started the old `scripts/*.sh`, which stop at a package (`passlib`) that is not used any more | Read; the same fault is I13 | Fixed: `deploy/linux/setup.sh` and `start.sh` |

### Small

| # | Where | Effect | Status |
|---|---|---|---|
| S1 | `/incidents`, `/detections`, `/events`, `/audit` | A very large `skip` gave HTTP 500 | Fixed (422) |
| S2 | `/ips/block` | A reason over 255 characters or a huge number of hours gave HTTP 500 | Fixed (422) |
| S3 | `/incidents/{id}/notes` | Empty notes were stored | Fixed (422) |
| S4 | `frontend/src/services/api.js` | The server explains invalid input with a list; pages put it on the screen as it is, which would crash them | Fixed in one place (`src/lib/errors.js`), with a test |
| S5 | `IpsView.jsx` | The end of a block showed only the time, so a block of 24 hours looked as if it ended now | Fixed: date and time |
| S6 | `README.md`, `docs/11` | "< 0.1 ms" for the block check; measured about 0.7 ms (`lab/results/p8_load.md`) | Fixed |
| S7 | `README.md` | Rights of the roles were wrong (analysts cannot send events, nobody manages controls or the system in the console); 7 views instead of 8 | Fixed |
| S8 | `docs/07` | Said that the development server passes API requests on; it does not | Fixed |
| S9 | `PROGRESS.md`, section 0 | Short results left out the strongest simple rival: 60% for grouping on foreign attacks (difference +9.0, not clear), 52% against our 40% for slow attackers under the limits. The detailed notes had the first one | Fixed |
| S10 | `demobank` database role | `demobank_user` may connect to the database `bankshield` (PostgreSQL default), but was given no rights there. Taking the connection right away would be one more barrier | Open, optional |
| S11 | `setup.ps1`, `reset.ps1` | Said "finished" even if packages, tables or the demo bank had failed, because PowerShell does not stop there | Fixed: every step is checked |
| S12 | `start.ps1`, `deploy/linux/start.sh` | A second start wrote over the process numbers, so `stop` could not stop the first one | Fixed: a second start is refused, with a test for each system |
| S13 | `IpsView.jsx` | The error of the form "Quarantine Threat IP" stood behind the dark layer | Fixed: it is in the form |
| S14 | `IpsView.jsx`, `/ips/status/{address}` | The check called any text, for example "junk", a clean address | Fixed (400), with a test |
| S15 | `IpsView.jsx` | "< 0.1 ms" for the block check, like S6 | Fixed: about 0.7 ms, measured in the lab |
| S16 | `IncidentsView.jsx`, `DetectionsView.jsx` | A refused note or acknowledgement showed no message | Fixed |
| S17 | `frontend/index.html` | The browser tab was called "frontend" | Fixed: BankShield |
| S18 | `scripts/sim_sqli.py` | Used 45.33.32.156, a real public address, as the attacker | Fixed: 203.0.113.156, a documentation address |
| S19 | `docs/04`, `docs/03`, `docs/08`, `docs/09`, `README.md` | Planned things were described as built (reports, user management, changing rules); wrong rule names | Fixed or marked as plan |

## The failed login of the user (2026-12-29, 01:59)
Not a fault in the login. The server log shows the right password and the key at 01:59:48; the demo was stopped at 01:59:55, so the code never arrived. The account is not enrolled; the next login shows a new key, and the old entry in the phone app must be deleted.

## Open: the user decides
1. **Done 2026-12-29: date and time are shown.** Dates in the console. Events, incidents, notes and the audit page show only the time. An event of 26 December looks as if it happened today. Proposal: date and time, as in S5.
2. **Done 2026-12-29: such transfers are not counted.** Transfers without a user name. `TRANSACTION_VELOCITY_BURST` counts all of them together, so four strangers within a minute give one alert "by user 'None'". The demo bank always sends the name. Proposal: skip the rule without a name. The rule for large transfers still works without a name.
3. **Done 2026-12-29: the 23 files are deleted, except `docs/10`** (still in the Git history). Old files that nothing used. `scripts/_common.sh`, `setup_backend_venv.sh`, `setup_frontend.sh`, `setup_nodejs.sh`, `setup_postgres.sh`, `start_all.sh`, `start_backend.sh`, `start_frontend.sh` (replaced by `deploy/linux`), `bankshield_context_export.md` (state of 26 December), `plan/` (first build guide, marked as historical), `BankShield_VMware_Ubuntu_No_Docker_Guide.pdf`, and `docs/09` (historical). `docs/10` (interview questions) is up to date again and can stay.
4. **S10**, optional.

Small and left as they are: the help of `lab/run_campaigns.py` says `--token <jwt>` but means the token for event senders (`lab/*.py` is not edited because its hash is stored with the results). `attacks.run --campaigns all` includes the held-out C2 and C4 and says so only afterwards.

## Checked and in order
- **Backend, read:** login, second factor, sessions, guess limits, tokens, roles on every endpoint in `api/v1`, body and rate limits, block list, audit chain and signatures, detection engine and most rules, correlation, entity risk.
- **Demo bank, read:** its weaknesses stay inside: listens only on local or private addresses, files only from its own folder, its database role has no special rights, events go only to a local address.
- **Secrets:** all 75 commits searched for common key formats. Only the documented demo passwords and the old public example key, which the server refuses.
- **Results:** P8 (adaptive, held-out, significance, version 2, load), test split, AIT-ADS grouping and order of alerts: section 0 of `PROGRESS.md` agrees with the result files.
- **Links** in all Markdown and HTML files: none dead.
- **Console in the browser**, on a throwaway database: all 8 pages at 1366 and 375 pixels, no page scrolls sideways. As analyst, manager and administrator: login with a new key, attack C1 as a chain, verdict, all steps from NEW to CLOSED, notes, block and release by hand, audit page and its check, sign out. HTML and hidden characters in a user name are shown as text.
- **Code, read:** `lab/`, `eval/`, `attacks/`, `scripts/`, `deploy/`, `frontend/src`, migrations and the rest of the backend. No fault that changes a stored result.
- **Numbers in the design notes** (`CORRELATION_DESIGN`, `RISK_DESIGN`, `AIT_ADS_FIT`, `AIT_ADS_RISK`, `WEB_FALSE_ALARMS`), `README.md`, `docs/`, `PLAN`, `PROGRESS` (with P3 to P5): a script looked up every decimal number in the result files, and the main tables were compared by eye. No difference.
- **Tests after the fixes:** backend 696, lab/eval/demobank/attacks 208 (one more runs only on Linux), console 8, build, lint without errors.

## Not checked
- Done 2026-12-29: a fresh clone of `4abe519` in the VM, `setup.sh` (76 seconds), `start.sh`, a second start (refused), `stop.sh`, start again, C1 played: one incident with 15 alerts.
- Once, a reload of the page asked for the login again. The server log shows no refused session. Five more reloads kept the login, so the cause is unknown.
- `23,116` and `9,186` alerts in `AIT_ADS_RISK.md` (development) are in no result file, so they could not be compared.
- The console was tried only in the browser of the Claude app (Chromium), also at phone size (375 x 812: no page is wider than the screen), not on a real phone. At phone size the incident list keeps its full height, so with few incidents one scrolls past an empty box to the details.
