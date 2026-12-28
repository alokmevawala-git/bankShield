# False alarms on public, ordinary web traffic (G18, G21)

## Method, written before any rule saw this data (2026-12-28)

**Question:** how often do the payload rules raise an alarm on ordinary web requests that the author did not write?

**Data:** `legitimate.zip` of the [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (open-appsec, Apache 2.0), 1,203,983,791 bytes, SHA-256 `58faee18...d778`. 692 recordings of people using real websites, 1,040,242 requests. **All of them are used, no sample.** Before writing this we looked only at the structure: fields, methods, lengths, hosts, body types.

**From request to event:** the function that the demo bank itself uses (`demobank/events.py`, `build_event`) makes the event: path decoded once, one text per query parameter, user agent, names with "token", "password" or "secret" hidden. Every request counts as answered with 200. Cookies, other headers and the body are not reported by the bank, so the rules do not see them.

**Rules:** the four payload rules as they are in the repository (SQL injection, command injection, path traversal, scanner name). They are frozen. The rules that need history (many failed logins, many 404 answers) are not tested, because the data has no times or answers.

**Measures**
1. *Main:* false alarms per 10,000 requests, for each rule and for "at least one rule". Every alarm counts as false, because the publisher calls all requests ordinary.
2. 95% interval by bootstrap (2,000 draws, seed 1337) over **websites** (the domain in the `Host` field), because requests to one site resemble each other. The same over recordings as a check.
3. Number of websites with an alarm, and the share of the site with the most alarms.
4. *Secondary:* only requests to the visited site itself, without advertising and tracking services; every different request counted once; values in form and JSON bodies up to 8,192 characters, as if the bank reported them too.
5. Which pattern of a rule matched first, to explain the result.

**One run.** No rule is changed because of the result. If a change looks useful, it is listed for the user, and it would need other data for a new test. If the script itself turns out to be wrong, the correction is reported here.

**Correction before the first result:** the first start stopped with a programming error while counting. It had shown and saved no number. Only the counting line was fixed, with a test.

**Limits known before:** websites, not bank interfaces. Published by a company that sells such a product. "Ordinary" is the publisher's word. The set says nothing about attacks that are missed.

## Result (2026-12-28, one run, all 1,040,242 requests)

**About 43 false alarms per 10,000 ordinary requests (0.43%), 95% interval 26 to 63.** Nearly all come from the SQL injection rule.

| Rule | False alarms | Per 10,000 requests | 95% interval, by website | Websites with an alarm |
|---|---:|---:|---|---:|
| SQL injection | 4,240 | 40.8 | 24.6 to 60.8 | 160 of 3,067 |
| Command injection | 71 | 0.7 | 0.2 to 1.3 | 15 |
| Path traversal | 141 | 1.4 | 0.6 to 2.1 | 21 |
| Scanner name | 0 | 0 | none seen | 0 |
| **At least one** | **4,452** | **42.8** | **26.3 to 62.8** | **187** |

By recording instead of website the interval is nearly the same (27.1 to 61.3).

| Other views, at least one rule | False alarms | of | Per 10,000 | 95% interval, by website |
|---|---:|---:|---:|---|
| Only the visited site, without advertising and tracking services | 1,446 | 478,245 | 30.2 | 6.3 to 62.2 |
| Every different request counted once | 3,845 | 606,506 | 63.4 | not computed |
| **Values in form and JSON bodies, if the bank reported them** | 12,868 | 188,069 | **684** | 477 to 933 |

### Where they come from
- **3,638 of the 4,240 SQL alarms are one pattern:** a text that ends in `--`, the start of an SQL comment. Most are the privacy code `1---` that advertising services attach to their requests.
- 589 are a quote followed by `#` or `--`, 474 of them of one shape in one tracking parameter.
- Path traversal: mostly links whose path begins like a server folder, such as `/var/www/...` or `/opt/...`.
- Command injection: program text sent along by analytics services.
- In **bodies** the same patterns meet program text and JSON inside JSON. 7,915 of the command injection alarms are its first pattern, a command name after `;`, `|` or a line break.

### What it means
- **G18 is answered with a number.** Until now it was 1 of 25 (test) and 1 of 24 (validation) ordinary texts by the author, which are hard cases on purpose. This is the first figure on requests that the author did not write.
- **G21:** the "0 false alarms" of the lab was indeed too good. The honest figure is 0.4% of requests.
- One false alarm per 234 requests is **a lot for a busy site**: 100,000 requests a day would give about 430 alerts. A bank does not send tracking codes, so its figure may be lower, but this data cannot show that.
- **Do not send request bodies to these rules as they are.** The demo bank does not, and this result is a reason to keep it so.

### Change made afterwards (2026-12-29, not measured)
At the user's wish the SQL rule now leaves out one exact text: the privacy code of advertising services (IAB "US Privacy String"), which is the version 1 and three of Y, N or `-`, for example `1---`. Everything else that ends in `--` still counts, also `id=1--`. The price: a value of exactly `1---`, `1Y--` or `1N--` raises no SQL alert.
**The 43 per 10,000 above belong to the rule before this change.** There is no new figure: this data led to the change, so it cannot test it. On the development texts (train and validation) the SQL rule finds the same as before: 173 of 281, 1 of 97 ordinary texts flagged.

### Wider change, not made
A text that ends in `--` could count only after a space, a quote or a bracket. That would remove most of the alarms, but it may miss attacks such as `id=1--`. The user decides; a new figure would then need other data or a split by website, because these results have now been seen.

### Limits
Websites, not bank interfaces. The publisher sells such a product and says the requests are ordinary; we did not check them one by one. The rules that need history were not tested. Nothing is said about missed attacks. 1,108 requests (0.1%) are larger than the demo bank accepts; it reports only the ends of their query.

## Repeat it
```
backend\.venv-win\Scripts\python -I eval\wcp_false_alarms.py
```
About 9 minutes with 7 processes. Numbers: `eval/results/wcp_false_alarms.json`. The requests come from real browsing, so examples stay in the git-ignored data folder.
