# Event-level red-team lab (P2)

Generates **labeled multi-stage attack campaigns mixed with benign traffic** as a stream of security events, then replays them in strict time order into BankShield. It is **not an attack on a live bank application**: no packets are sent to any target, and attack strings are only text inside event fields. A live target is added in P2b (demo bank, isolated VM).

## Run
```powershell
backend\.venv-win\Scripts\python -m lab.run_campaigns --campaigns all --speed fast --seed 1 --replay offline
.\tasks.ps1 lab          # same, via the task runner (make lab on Linux)
backend\.venv-win\Scripts\python -m pytest lab\tests eval\tests -q
```
`all` means every campaign except the held-out ones (see below) and C7, which was added after the baseline and runs as its own stream (`--campaigns C7`; `lab.multiseed` includes it).

Many seeds with confidence intervals (about 45 s for 10 seeds at 3 speeds):
```powershell
backend\.venv-win\Scripts\python -m lab.multiseed --name my_run
```
It writes `lab/results/multiseed_<name>.json` and `.md`. The baseline of the original rules is `multiseed_baseline.md`. Do not reuse the name `baseline`: it would overwrite that file.

`--replay offline` runs the real detection engine and risk scoring in-process on an in-memory SQLite database: no server and no PostgreSQL. `--replay live` POSTs to a running backend (needs PostgreSQL and the ingestion token, which it reads from `backend/.env`; create it with `scripts/ingest_token.py`). `--replay none` only writes the dataset.

**Show an attack in the console:** start BankShield, then
```powershell
backend\.venv-win\Scripts\python -m lab.run_campaigns --campaigns C1 --replay live --until-now --no-reset
```
and open Incidents. The newest "Attack chain" shows its graph and timeline, and the Overview charts show the events. `--until-now` moves the invented events so that the last one is now; without it they are in March 2026 and the live charts do not show them. `--no-reset` keeps the events that are already stored; without it they are deleted first.

Output (`lab/out/<run_id>/`, git-ignored; summaries kept in `lab/results/`): `events.jsonl`, `labels.json` (ground truth per event), `manifest.json` (args, git sha, Python version, SHA-256 of the events), and with replay `detections.json`, `coverage.json`, `coverage.md`.

## Correlation (P4)
```powershell
backend\.venv-win\Scripts\python -m lab.correlation_eval tune     # settings, seeds 1 to 5
backend\.venv-win\Scripts\python -m lab.correlation_eval final    # frozen settings against simpler methods, seeds 11 to 20
```
Each takes a few minutes and writes `lab/results/correlation_tuning.*` or `correlation.*`. The design and metrics are in `improvement/CORRELATION_DESIGN.md`.

## Accumulated risk (P5)
```powershell
backend\.venv-win\Scripts\python -m lab.risk_eval tune     # settings and sensitivity, seeds 1 to 5
backend\.venv-win\Scripts\python -m lab.risk_eval final    # frozen settings, simple count and ablation, seeds 11 to 20
```
Replays are kept in `lab/out/risk`, one folder per version of the code, so any edit to the backend or the lab makes new ones (about 4 minutes). Old folders can be deleted. `final` stops if it does not match the engine. Design: `improvement/RISK_DESIGN.md`.

## Rigor (P8)
```powershell
backend\.venv-win\Scripts\python -m lab.p8_eval adaptive      # attackers who know the rules, seeds 21 to 30, about 9 minutes
backend\.venv-win\Scripts\python -m eval.significance         # tests, sweep and charts; needs both "final" runs above
backend\.venv-win\Scripts\python scripts\load_test.py run     # throughput and latency; run nothing else meanwhile
```
| Result | File in `lab/results/` |
|---|---|
| Attackers who change addresses, stay under the limits, disguise payloads or reverse the order | `p8_adaptive.md` |
| Significance tests for RQ1 and RQ2 | `p8_significance.md` |
| Other ticket limits, precision and recall | `p8_sweep.md`, `p8_sweep.svg`, `p8_precision_recall.svg` |
| Load test | `p8_load.md` |
| Held-out campaigns C2 and C4, one run | `p8_held_out.md`, `multiseed_p8_final.md` |

### Two versions of the correlation rules (P8.7)
```powershell
backend\.venv-win\Scripts\python -m lab.correlation_v2 develop    # each addition of version 2, development attacks, seeds 1 to 5
```
`lab.correlation_v2 final --final` ran both versions once on the new attacks in `held_out_v2/` (seeds 31 to 40). It must not be repeated after a change to version 2. Results: `p8_correlation_v2_develop.md`, `p8_correlation_v2_final.md`.

`lab.p8_eval held-out --final` is the one final run on C2 and C4. It must not be repeated after a change to the rules.

## Layout
| File | Role |
|---|---|
| `scenarios/*.yaml` | Campaigns C1 to C7 and regression scenarios S1 to S5 (steps, tactic, technique, timing, event template) |
| `clock.py` | Simulated clock and speed profiles: `fast` x1 (minutes), `normal` x24 (hours), `low-and-slow` x720 (days). Timestamps are computed, never slept |
| `actors.py` | Campaign compiler, benign-user generator (daily pattern, typos, normal transfers, analyst work, hard-negative text from the P1 **train** split) |
| `adaptive.py`, `p8_eval.py` | Attackers who adapt, and the evaluation of these and of the held-out campaigns (P8) |
| `correlation_v2.py`, `dev_v2/`, `held_out_v2/` | Version 1 against version 2 of the correlation rules, with its development attacks and its held-out attacks (P8.7) |
| `generate.py` | Merges campaigns and noise into one strictly ordered stream with opaque ids `E000001...` |
| `labels.py`, `runner.py`, `coverage.py`, `run_campaigns.py` | Ground truth and manifest, replay, coverage report, CLI |

## Ground truth
Every event has a label in `labels.json`: `attack` plus `campaign_id`, `instance`, `step_id`, `tactic`, `technique` (benign: `kind` = benign, typo, hard-negative or analyst-work). Labels are never placed inside events; events carry only an opaque `lab_id` in `metadata`.

## Held-out campaigns (P2.12)
**C2 and C4 are held out.** Do not tune rules, windows, weights or thresholds on them. They are refused unless `--include-held-out` is given (baseline or final run only), and they run as their own stream. `scenarios/HELD_OUT.json` stores their hashes, and a test fails if they change. For tuning a structuring rule (P3.7), write a new development campaign.

This is a weak hold-out: the author wrote C2 and C4 and has seen the baseline results on them. S2 and S5 (development) also use techniques that appear in C2. Campaigns written after the detectors are frozen (P8) are the stronger test.

## Determinism and isolation
Same arguments give byte-identical output (tested). Replay order is checked before every run. Offline mode uses a fresh in-memory database each time. For live mode, use a separate test database and reset it between runs. All IPs come from the RFC 5737 documentation ranges.

## Stated limitations (carry into the thesis)
1. Events are generated by the same person who wrote the detectors, so the lab can be "too easy" or biased. The adaptive attacks (`adaptive.py`) were written after the rules were frozen, but by the same author. C2 and C4 are a weak hold-out: the author had seen how the first rules did on them.
2. No real network or bank application is exercised. The IPS middleware cannot see the fake `source_ip` values in event bodies, and payload rules see text in event fields rather than real HTTP bodies.
3. An attack counts as found when one alert or ticket belongs to it. That does not mean that every step was seen, or that it was seen in time.
4. Geolocation for C5 is carried as event metadata (`geo`) because no GeoIP source is chosen yet (open question Q3).
5. Benign behavior is a simple statistical model (60 users, hour-of-day weights, lognormal transfers), not real bank data.
