# Corpus data sources

| Part | Source | License | Notes |
|---|---|---|---|
| Malicious SQLi, command injection, path traversal, scanner user-agent strings | **Author-written.** Re-created from technique descriptions in public material (OWASP cheat sheets and testing guide, tool documentation). No third-party list was copied. | Project's own | Plain and evasion variants, tagged `technique`. |
| Public malicious payloads (540 samples, ids P....) | **SecLists** (`danielmiessler/SecLists`, commit `2a00d9c`), **PayloadsAllTheThings** (`swisskyrepo/PayloadsAllTheThings`, commit `22a2a5f`), **OWASP CRS regression tests** (`coreruleset/coreruleset`, commit `f6d2825`). 139 individual text files (2.5 MB), never whole repos. | MIT, MIT, Apache-2.0 (texts in `external/licenses/`, notice in `THIRD_PARTY_NOTICES.md`) | Downloaded 2026-12-26 with the user's approval by `fetch_public.py`; selection and filters in `build_public.py`; hashes in `external/manifest.json`. |
| Benign hard negatives | **Author-written** (names with apostrophes, ordinary sentences that contain SQL or shell words, query strings with `&id=`, user agents of real browsers and clients). | Project's own | Tagged `hard-negative`. |

**Not part of the corpus:** the alert dataset AIT-ADS (Landauer et al. 2024, Zenodo 8263181, CC BY 4.0) and its labels for each alert (`ait-aecid/alert-data-set`, commit `ce927dd`, GPL-3.0). Both stay in `external/raw/`, not in git. Used by `ait_ads_fit.py`, `ait_ads_eval.py` and `ait_ads_risk.py`; see `improvement/AIT_ADS_FIT.md` and `AIT_ADS_RISK.md`.

**Also not part of the corpus:** 1,040,242 ordinary requests of the WAF Comparison Project (`openappsec/waf-comparison-project`, `legitimate.zip`, 1,203,983,791 bytes, SHA-256 `58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778`, Apache 2.0), downloaded 2026-12-28. Stays in `external/raw/wcp_legitimate/`, not in git. Used once by `wcp_false_alarms.py`; see `improvement/WEB_FALSE_ALARMS.md`.

## How the public part is built (and what it does not do)
- `fetch_public.py` pins every repo to a commit and records a SHA-256 per file. Raw files stay in `external/raw/` (git-ignored); the manifest and licences are tracked.
- `build_public.py` makes `data/public_samples.jsonl`. Its filters never look at what BankShield detects, so the public part cannot be tuned to the rules: length of at least 6, at least 2 symbol characters, no template placeholders, no comment lines, and command injection must contain a shell metacharacter. Near-duplicates (same traversal pattern, numbers, or commix random token) count once, and anything equal to an author-written sample is dropped.
- Caps keep one source from dominating: 20 lines per text file, 40 for commix (8,262 lines), 2 per CRS rule file. Selection is seeded and deterministic.
- CRS samples come only from tests that expect the rule to fire, and only from the request URI or body. Full XML and multipart bodies are kept as a WAF would see them.
- `technique=evasion` means the payload is written with double percent-encoding, overlong or Unicode forms, `%00`, inline comments or escapes. Single percent-encoding counts as plain, as in the author-written set. It is a property of the text, not of whether a rule catches it.
- `build_corpus.py` merges both parts and splits 60/20/20 (seed 1337, stratified by label, category and evasion). Any group of near-duplicates is moved wholly into train, so a payload and its variants never sit in both train and test. `eval/tests/test_public.py` checks this.

## Limits (state these in the thesis)
- **Labels on the public part are source-asserted**, not hand-verified: a SecLists SQLi file gives `sqli`. A hand check of 48 random samples found about 4 questionable (one list comment, a base64-wrapped traversal tagged plain, a few borderline LFI targets, one CRS case for a different rule). Estimate a few percent label noise; recall on the public part is therefore a lower bound with some unfairness in it.
- **All benign samples are still author-written** (122, 806 in total). Prevalence is about 85% malicious, so precision is not comparable to production traffic. False-positive rates rest on author-written benign text only. The rate on public ordinary traffic was measured separately on 2026-12-28: 43 false alarms per 10,000 requests (`improvement/WEB_FALSE_ALARMS.md`).
- The author-written part was written by the same person who wrote the rules. The public part exists to measure that bias: on train+val, recall on public payloads is far below recall on author-written ones (command injection 0.07 vs 0.86, path traversal 0.31 vs 0.82, SQL injection 0.58 vs 0.68).
- CRS tests are regression tests built to be hard (bypass attempts for specific WAF rules), so they are tougher than typical traffic.
- Samples are text only. They are passed to the rules as strings and never executed.
- The `scanner` rule is signature-based on the User-Agent. Scanner samples that hide their identity (tagged `evasion`) are not detectable by design and are reported separately. No public scanner list was added.
- Stateful rules (brute force, privilege abuse, transaction anomaly, scanner burst/fuzzing) are not part of this corpus. They are evaluated in the P2 lab.

## Reproduce
```
backend\.venv-win\Scripts\python -m eval.fetch_public     # downloads the 139 files into external/raw/ (needs internet)
backend\.venv-win\Scripts\python -m eval.build_public     # raw files -> data/public_samples.jsonl
backend\.venv-win\Scripts\python -m eval.build_corpus     # author + public -> data/corpus.jsonl and splits (deterministic)
backend\.venv-win\Scripts\python -m eval.run_eval   # train+val only; prints. baseline.json is the pre-P3 result, do not overwrite it
```
Splits are frozen by hashes in `data/splits/SHA256SUMS.json`. The runner refuses to evaluate the `test` split unless `--final` is given. The test split has never been evaluated. `results/baseline_author_only.json` is the earlier baseline (270 author-written samples) kept for comparison.
