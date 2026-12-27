# Third-party notices

`data/public_samples.jsonl` and the files derived from it (`data/corpus.jsonl`, `data/splits/*.jsonl`) contain attack payload strings taken from the projects below. They are used as test data only, as plain text, and never executed. Full licence texts are in `external/licenses/`.

| Project | Source | Licence | Copyright |
|---|---|---|---|
| SecLists | https://github.com/danielmiessler/SecLists (commit 2a00d9c9a9aa4055e66d7dd0998dde87bad58e96) | MIT | Copyright (c) 2018 Daniel Miessler |
| PayloadsAllTheThings | https://github.com/swisskyrepo/PayloadsAllTheThings (commit 22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a) | MIT | Copyright (c) 2019 Swissky |
| OWASP CRS (regression tests) | https://github.com/coreruleset/coreruleset (commit f6d2825d3195a7498a22e1e6f78e42d2fc143a1c) | Apache-2.0 | OWASP CRS project and contributors |

Each sample's `source` field names the exact file it came from. The selection and filtering are this project's own work.

## Used for measurements, not included in this repository
| Project | Source | Licence |
|---|---|---|
| WAF Comparison Project, legitimate requests | https://github.com/openappsec/waf-comparison-project | Apache-2.0 |
| AIT Alert Data Set (Landauer et al. 2024) | https://zenodo.org/records/8263181 | CC BY 4.0 |
| Labels for each alert of that data set | https://github.com/ait-aecid/alert-data-set (commit ce927dd) | GPL-3.0 |

Only counts computed from them are published here.
