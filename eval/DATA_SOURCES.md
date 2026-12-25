# Corpus data sources

| Part | Source | License | Notes |
|---|---|---|---|
| Malicious SQLi, command injection, path traversal, scanner user-agent strings | **Author-written.** Re-created from technique descriptions in public material (OWASP cheat sheets and testing guide, tool documentation). No third-party list was copied. | Project's own | Plain and evasion variants, tagged `technique`. |
| Benign hard negatives | **Author-written** (names with apostrophes, ordinary sentences that contain SQL or shell words, query strings with `&id=`, user agents of real browsers and clients). | Project's own | Tagged `hard-negative`. |

## Limits (state these in the thesis)
- The corpus is small (270 samples) and written by the same person who evaluates the rules. Results are indicative, and the confidence intervals are wide. This is the "author wrote both sides" threat to validity.
- Planned improvement (P1 extension): add a public corpus (for example SecLists or PayloadsAllTheThings fragments, or the OWASP CRS regression tests). Before adding any, check its license, record it in this file, and download it only with the user's approval.
- Samples are text only. They are passed to the rules as strings and never executed.
- The `scanner` rule is signature-based on the User-Agent. Scanner samples that hide their identity (tagged `evasion`) are not detectable by design and are reported separately.
- Stateful rules (brute force, privilege abuse, transaction anomaly, scanner burst/fuzzing) are not part of this corpus. They are evaluated in the P2 lab.

## Reproduce
```
backend\.venv-win\Scripts\python -m eval.build_corpus     # rewrites data/ (deterministic, seed 1337)
backend\.venv-win\Scripts\python -m eval.run_eval --out baseline.json
```
The splits are frozen by hashes in `data/splits/SHA256SUMS.json`. The runner refuses to evaluate the `test` split unless `--final` is given.
