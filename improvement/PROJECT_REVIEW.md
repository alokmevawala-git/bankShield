# Review of the whole project (started 2026-12-29)

State: **in progress.** Every finding was reproduced, or the line and the input that cause it are named. Nothing used up (held-out attacks, test split, foreign data) was run again.

## Findings

### Serious
None found so far.

### Medium

| # | Where | Effect | Evidence | Status |
|---|---|---|---|---|
| M1 | `backend/app/services/ips_service.py` | An automatic block replaced a longer block set by a person: 24 hours or "no end" became 2 hours | Test failed before the fix | Fixed; an automatic block never shortens the block of a person |
| M2 | `backend/app/schemas/ips.py` | A block by hand took values that cannot work: 0 hours meant forever, -1 was recorded but blocked nobody, "not an address" was stored | Tests failed before the fix | Fixed: address checked, 1 hour to 1 year, or no end if `null` |
| M3 | `frontend/vite.config.js` | A proxy for `/api` that the console does not use. With `BIND_HOST` set, requests through it reach the backend from 127.0.0.1, which is a trusted proxy, so a client could choose its address in `X-Forwarded-For` | Read in the code, not tried | Fixed: proxy removed |
| M4 | `deploy/windows/setup.ps1`, line 28 | The first-time setup stops in a fresh clone: Windows Application Control blocks the new `pip.exe` | Fresh clone, setup ended after 19 s with this error | **Open, the user decides.** `python -m pip`, as in the line above it, would not need `pip.exe`; not tried, because of the rule not to bypass Application Control |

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

## The failed login of the user (2026-12-29, 01:59)
Not a fault in the login. The server log shows the right password and the key at 01:59:48; the demo was stopped at 01:59:55, so the code never arrived. The account is not enrolled; the next login shows a new key, and the old entry in the phone app must be deleted.

## Checked and in order
- **Backend, read:** login, second factor, sessions, guess limits, tokens, roles on every endpoint in `api/v1`, body and rate limits, block list, audit chain and signatures, detection engine and most rules, correlation, entity risk.
- **Demo bank, read:** its weaknesses stay inside: listens only on local or private addresses, files only from its own folder, its database role has no special rights, events go only to a local address.
- **Secrets:** all 75 commits searched for common key formats. Only the documented demo passwords and the old public example key, which the server refuses.
- **Results:** P8 (adaptive, held-out, significance, version 2, load), test split, AIT-ADS grouping and order of alerts: section 0 of `PROGRESS.md` agrees with the result files.
- **Links** in all Markdown and HTML files: none dead.
- **Tests after the fixes:** backend 693, lab/eval/demobank/attacks 207, console 8, build, lint without errors.

## Not checked yet
- Console in the browser, every page, computer and phone size.
- The rest of the first-time setup after M4.
- `lab/`, `eval/`, `attacks/`, `scripts/`, `deploy/linux`, most of `frontend/src`: code not read.
- Numbers in the design notes in `improvement/`, in `attacks/results`, and older phases (P3 to P5).
- Outdated documents and unused files (`plan/`, `scripts/*.sh`, `bankshield_context_export.md`, the PDF guide and its `Zone.Identifier`, `docs/09`, `docs/10`).
