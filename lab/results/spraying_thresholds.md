# Password-spraying thresholds on C3

Share of C3 spray events detected by the spraying rule alone: mean over 10 seeds (95% t interval).

- Event-level lab only, development campaign. The author wrote both the campaign and the rule.
- In this lab every customer has their own IP, so the benign column says nothing about shared addresses (offices, mobile carriers).

| Window | Min. users per IP | fast | normal | low-and-slow | Benign failed logins flagged |
|---|---|---|---|---|---|
| 1 h | 3 | 80.0% | 68.5% (66.3% to 70.7%) | 0.0% | 0/608 |
| 1 h | 5 | 60.1% (59.2% to 61.0%) | 30.5% (25.8% to 35.2%) | 0.0% | 0/608 |
| 1 h | 8 | 30.5% (28.0% to 33.0%) | 2.9% (1.2% to 4.6%) | 0.0% | 0/608 |
| 24 h | 3 | 80.0% | 80.0% | 61.3% (57.8% to 64.8%) | 0/608 |
| 24 h | 5 | 60.1% (59.2% to 61.0%) | 60.1% (59.2% to 61.0%) | 20.5% (16.3% to 24.7%) | 0/608 |
| 24 h | 8 | 30.5% (28.0% to 33.0%) | 30.5% (28.0% to 33.0%) | 1.5% (0.1% to 2.9%) | 0/608 |
| 72 h | 3 | 80.0% | 80.0% | 79.9% (79.6% to 80.2%) | 0/608 |
| 72 h | 5 | 60.1% (59.2% to 61.0%) | 60.1% (59.2% to 61.0%) | 58.9% (57.5% to 60.3%) | 0/608 |
| 72 h | 8 | 30.5% (28.0% to 33.0%) | 30.5% (28.0% to 33.0%) | 26.8% (23.6% to 29.9%) | 0/608 |
