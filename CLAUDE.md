# BankShield: project instructions for Claude

BankShield is an M.Tech thesis project: a software-only SOC platform (FastAPI, PostgreSQL, React). The thesis contribution is **temporal correlation** plus **risk-based alerting**, evaluated on an **event-level red-team lab**.

## At the start of every session
1. Read `improvement/PROGRESS.md` first. It holds the current phase and step, what is done, open issues, and open questions.
2. Read `improvement/ROADMAP.md` for the step list, and `improvement/PLAN.md` for exit criteria.
3. Tell the user in two or three lines where we left off and what the next step is. Then continue from there unless they say otherwise.
4. `improvement/RESEARCH_AND_ADDONS.md` has the sources behind the plan. Read it only when a decision needs the rationale.

## During work
- Work one phase at a time, in the order in `ROADMAP.md`. Do not start a phase until the previous one meets its exit criteria.
- Commit messages carry the step number, for example `P2.5: add C1 campaign`. Commit only when the user asks.
- When something fails or blocks, add it to the Issues table in `PROGRESS.md` straight away.
- Never tune detection on the frozen test split.

## Before ending a session (or when the user says they are stopping)
Update `improvement/PROGRESS.md`:
- Current stage table (phase, step, status, next action, blocked?).
- Tick finished steps in the "Done" list and in the phase status table, with dates.
- Add issues faced, and new gaps or decisions needed.
- Fill in any metrics that were measured.
- Add one row to the session log.

## Session handoff ("set up for next session")
When the user says anything like "set up for next session", "wrap up", "I'm done for today", "save progress" or "prepare handoff", do all of the following, in this order, without asking again:
1. Update `improvement/PROGRESS.md`: current stage table, ticked steps with dates, issues, new gaps and decisions, measured metrics, and a new row in the session log.
2. Rewrite the **"Next session brief"** section at the top of `improvement/PROGRESS.md` (use the table already there as the template). Keep it short and specific: the exact next step, the commands to run, files touched this session, anything half-finished, and anything the user must decide or provide.
3. If this session changed the plan itself (phases, scope, decisions), update `PLAN.md` and `ROADMAP.md` to match, and add a line to the decision log in `PROGRESS.md`.
4. Update memory only if something durable changed (for example the thesis scope or a user preference). Do not copy progress details into memory, because PROGRESS.md owns them.
5. Show the user `git status`, and **ask** whether to commit. Do not commit or push unless they say yes.
6. Finish with a 3-line summary: what was done, what is next, what is blocked.

## Facts to keep in mind
- Do not trust README claims (for example "25 tests pass") until P0 has verified them.
- No Docker. Development runs natively on the Windows 11 host with PowerShell (WSL is optional, not required). Keep new code OS-neutral (`pathlib`, no shell-specific calls). The GitHub repo ships setup scripts (`deploy/linux` for Ubuntu 24.04, `deploy/windows`) so one clone and one script set up a VM.
- The event-level lab (P2) only generates events. It is not a real attack on a bank app. Say so wherever its results are reported.
- P2b adds a deliberately vulnerable **demo bank** (`demobank/`, own FastAPI app and database) as a live attack target. Live attacks run only inside an isolated VM (host-only network, snapshots, no shared folders) and only against the demo bank. Never attack anything else.
- Lab tooling uses documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). The old `backend/.venv` is a Linux venv from WSL; on Windows use `backend\.venv-win`.
- Items marked **[verify]** in `RESEARCH_AND_ADDONS.md` have not been confirmed from a primary source.
