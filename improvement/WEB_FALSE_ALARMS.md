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
