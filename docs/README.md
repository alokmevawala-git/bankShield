# BankShield documentation

Start with the [short tour](how-it-works.html) ([PDF](how-it-works.pdf)) or the [thesis](thesis/thesis.pdf). How to install and start: [main README](../README.md).

| Document | Content |
|---|---|
| [thesis/](thesis) | The thesis: one Markdown file for each chapter, and the whole as [HTML](thesis/thesis.html) [PDF](thesis/thesis.pdf) and [Word](thesis/thesis.docx) |
| [15 Traceability matrix](15-traceability.md) | Requirement or research question, code, test, evidence |
| [16 Decision records](16-decisions.md) | Why the system is built as it is, and what each decision costs |
| [17 Demo script](17-demo-script.md) | 10 minutes, with what to do if something fails |
| [12 Failure policy](12-failure-policy.md) | What stays open and what closes when a part fails |
| [13 Compliance mapping](13-compliance-mapping.md) | NIST CSF 2.0, PCI DSS v4.0.1 and RBI 2026, with what is missing |
| [14 Threat model](14-threat-model.md) | Threats against the platform itself (STRIDE) |

## Guides by topic

| Document | Content |
|---|---|
| [01 Architecture and overview](01-architecture-and-overview.md) | The parts and how an event moves through them |
| [02 Environment and setup](02-environment-and-system-setup.md) | Details of the installation |
| [03 Database](03-database-design-and-models.md) | Tables and relations |
| [04 Login and roles](04-auth-and-rbac.md) | Sessions, second factor, roles |
| [05 Detection and risk](05-detection-engine-and-risk-scoring.md) | Event model, rules, score of an alert |
| [06 Incidents and audit log](06-incident-response-and-audit-logging.md) | Life of an incident, tamper evidence |
| [07 Console](07-react-soc-dashboard.md) | Structure of the console |
| [08 Security testing](08-security-testing-and-scenarios.md) | Attack scenarios and evidence |
| [10 Interview preparation](10-interview-prep-and-resume.md) | Questions and answers |
| [11 Block list](11-ids-ips-active-defense.md) | Blocking of addresses |

Guides 01 to 11 began as the plan of the first build and were corrected in parts. Where they differ from the thesis, the thesis is right. There is no document 09.
