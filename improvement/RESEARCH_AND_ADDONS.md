# BankShield: Research Findings and Recommended Add-ons (M.Tech level)

Written 2026-12-26. Companion to [PLAN.md](PLAN.md), [ROADMAP.md](ROADMAP.md) and [PROGRESS.md](PROGRESS.md).

> **Reading this honestly:** the web search tool returned limited, mostly US-hosted material. Anything marked **[verify]** is a claim I could not confirm from a primary source. Check it before it goes into your thesis.

---

## 1. Where the project stands against industry practice

| Area | BankShield today | Industry / research norm | Gap |
|---|---|---|---|
| Detection logic | 7 hard-coded Python regex rules | Rules as data (Sigma, Suricata, CRS) with ATT&CK tags, tests and CI | Large |
| Alert handling | Each detection is scored alone | Alerts grouped into incidents by entity and time, mapped to kill chain or ATT&CK tactics | **Largest, and it is your designed contribution** |
| Risk scoring | One event, weights 40/25/20/15 | Risk-based alerting: risk accumulates per entity, and a notable fires on a threshold | Large |
| Compliance mapping | NIST CSF `PR.AC`, PCI 10.2 / 11.4 | NIST CSF 2.0 renamed `PR.AC` to `PR.AA` and added the Govern function | **Your mapping uses CSF 1.1 names** |
| Audit log | "Immutable" in the same database | Hash chain or Merkle tree with a signed digest stored outside the DB | Medium. "Immutable" is not true as built |
| Data schema | Custom | OCSF (Detection Finding) or ECS | Medium |
| Validation | None | Labeled data, a baseline tool to compare against, adversary emulation | Large |
| Network layer | App-layer only | Suricata / Zeek producing EVE JSON | Your slide already plans this |

---

## 2. Research findings

### 2.1 Alert correlation (supports your "Temporal correlation" box)
- **Kill-chain state machines** (Wilkens et al., [arXiv 2103.14628](https://arxiv.org/pdf/2103.14628)): cluster alerts into meta-alerts, assign candidate attack stages, and keep only paths that follow valid kill-chain transitions. The authors note most earlier work detects a single stage only.
- **Graph-based alert groups** (Eckhoff et al., [arXiv 2509.12923](https://arxiv.org/pdf/2509.12923)): group alerts inside time windows, build graphs, and match new groups against known incidents to cut alert fatigue.
- **GARNET** ([AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/36994/40956)): graph correlation reduces alert volume, but the graphs are too complex for analysts. It reports an average false-positive reduction of 80% across six attack scenarios by adding an LLM explanation layer.
- **Survey** ([arXiv 2605.08316](https://arxiv.org/pdf/2605.08316)): places correlation as both the route to attack-narrative reconstruction and a way to cut alert volume.
- **What I could not find:** standard metrics for correlation quality. You will need to define your own (see section 4, RQ1).

### 2.2 Risk-based alerting
Splunk ES uses *risk modifiers* (score, risk object, object type) that accumulate against an entity. A notable is raised when a threshold is crossed. Defaults include a 24-hour score threshold and a 7-day rule that fires when the number of distinct ATT&CK tactics `dc(tactic)` exceeds a limit. Thresholds can be tuned by confidence and asset criticality. See [Splunk docs](https://docs.splunk.com/Documentation/ES/7.1.0/RBA/HowRBAWorks) and [risk modifiers](https://docs.splunk.com/Documentation/ES/7.3.0/RBA/RiskModifiers). **Splunk docs vary by version, so check yours.**

This is the industry-standard form of the "risk scoring, refactoring" box on your slide.

### 2.3 Standards and frameworks
- **NIST CSF 2.0:** `PR.AC` was moved into **`PR.AA`** (identity management, authentication and access control), revised and renumbered. `DE.AE`, `DE.CM` and `RS.AN` still exist. `RS.RP` moved into a new `RS.MA` (incident management). **Govern (GV)** is a new function. See [NIST FAQ](https://nist.gov/cyberframework/faqs) and the [IBM overview](https://ibm.com/think/insights/nist-cybersecurity-framework-2). Subcategory-level mapping needs NIST's official transition spreadsheet **[verify]**.
- **PCI DSS v4.0.1:** effective 31 March 2025, with automated log review and MFA among the notable items ([SecurityMetrics](https://www.securitymetrics.com/blog/a-guide-to-new-requirements-in-pci-dss-4-0-1)). Requirement 11.5 covers intrusion detection and prevention at the perimeter and critical points of the cardholder data environment. **I could not retrieve the exact text of 10.2 and 10.3. Read the official PCI SSC PDF before citing it [verify].**
- **RBI (India):** the search showed RBI cybersecurity and digital-payment directions with a "Cyber Security Operations Centre" chapter (governance, capabilities, staff), and an earlier payment-system-operator direction requiring defined KRIs and KPIs for security controls ([RBI Master Directions](https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13625)). **I could not read the SOC obligations, and I'm not sure which direction applies to which type of bank [verify on rbi.org.in].** For an Indian M.Tech thesis, mapping to RBI is likely worth more than a second Western framework.
- **OWASP API Security Top 10 (2023):** API1 BOLA, API2 Broken Authentication, and so on ([OWASP](https://owasp.org/projects/api-security-project)). Banking APIs are a natural fit, and you currently have no BOLA scenario.

### 2.4 Detection engineering
- **Sigma + pySigma:** rules as YAML with `tags` for ATT&CK techniques, converted by pySigma backends, validated with `sigma check` in CI, and visualized as an ATT&CK Navigator coverage layer ([SigmaHQ](https://github.com/SigmaHQ/sigma)).
- **Atomic Red Team and CALDERA:** Atomic Red Team has wide technique coverage (hundreds of tests). CALDERA organizes "abilities" into "adversaries" and runs through agents, which is heavier to operate ([Zscaler comparison](https://www.zscaler.com/blogs/cybersecurity-best-practices/comparing-red-team-platforms), community source, so treat counts as approximate). Both are meant for authorized environments only. For a web-banking app, a **scripted multi-stage campaign runner** is simpler than either, and can still be tagged with ATT&CK techniques.
- **OWASP CRS / ModSecurity as a baseline:** higher paranoia levels enable more rules, which raises detection and false positives together ([OWASP paranoia mode](https://wiki.owasp.org/index.php/OWASP_ModSec_CRS_Paranoia_Mode)). I found no rigorous peer-reviewed WAF-versus-WAF benchmark, so a head-to-head on your own corpus is original work.

### 2.5 Network layer and schemas
- **Suricata EVE JSON:** one JSON stream of alerts, flows and protocol records, with a `flow_id` for correlation and a shipped JSON schema ([Suricata docs](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)). This fits your "Suricata replay" box: replay a pcap, read `eve.json`, post alerts to `/api/v1/events`.
- **OCSF:** the Findings category has **Detection Finding** (class 2004 in Cisco's implementation), Incident Finding and others ([Splunk](https://www.splunk.com/en_us/blog/security/elevating-security-the-growing-importance-of-open-cybersecurity-schema-framework-ocsf), [Cisco](https://developer.cisco.com/docs/cisco-xdr/exporting-xdr-detection-findings-exporting-xdr-detection-findings/)). I could not compare it field-by-field with ECS **[verify]**.

### 2.6 Datasets (if you use any)
- CICIDS2017 and CSE-CIC-IDS2018 contain labeling and flow-construction errors that change published results ([Engelen et al.](https://lirias.kuleuven.be/retrieve/713070), [Lanvin et al.](https://hal.archives-ouvertes.fr/hal-03775466), [Rosay et al.](https://www.scitepress.org/Papers/2022/107740/107740.pdf)). **Use a corrected version and say so in the thesis.**
- Fraud: PaySim (about 6.36M synthetic mobile-payment rows) and IEEE-CIS (about 590K rows, 3.5% fraud) are common ([SilIF](https://arxiv.org/pdf/2605.26135)). I found no single study comparing Isolation Forest and supervised models under drift on both, so a small comparison would be a modest original contribution. It is optional.

### 2.7 Tamper-evident audit logging
Common pattern: each row stores a hash of its content plus the previous row's hash. Merkle trees add efficient proofs, and periodically published signed digests let an auditor check later states ([dev.to example](https://dev.to/elwin_ernst/building-a-tamper-evident-audit-log-in-nestjs-with-hash-chains-4l76), [arXiv 2306.01886](https://arxiv.org/pdf/2306.01886), [research.swtch.com/tlog](https://research.swtch.com/tlog)).
**Important caveat (my reasoning, not from a source):** a chain stored in the same database can be rebuilt by anyone with write access. It is only tamper-*evident* if the latest hash is anchored somewhere the attacker cannot reach (a signed digest, a separate host, or an append-only file). Your README calls the log "immutable", which overstates what exists today.

---

## 3. Recommended add-ons

Effort is rough focused days. **Core** items form the thesis. **Standard** items bring the work up to industry practice. **Stretch** items are optional.

### Core: the thesis contribution
| ID | Add-on | What to build | Evidence it produces | Effort |
|---|---|---|---|---|
| A1 | **Temporal correlation engine** | Entity extraction (user, IP, session, account), a sliding window, a graph of detections, and a chain model using ATT&CK tactics (recon, initial access, credential access, privilege escalation, impact). Allow only plausible tactic transitions, in the spirit of Wilkens et al. | Alerts-to-incidents reduction, chain recall and precision, time to first alert on a chain | 8 to 10 |
| A2 | **Risk-based alerting refactor** | Move from per-event scoring to per-entity accumulated risk. Add decay over time, a tactic-diversity term, and threshold tiers (ticket, quarantine). Keep the explainable factor breakdown. | Detects low-and-slow chains that per-event thresholds miss. Ablation of each factor. | 4 to 5 |
| A3 | **Red-Team Lab (campaign runner)** | Scripted multi-stage campaigns with ground-truth labels and ATT&CK technique tags: for example recon, credential stuffing, account takeover, fraudulent transfer. Include slow variants and benign noise. Authorized, local-only. | The labeled sequences that A1 and A2 are evaluated on | 5 to 6 |
| A4 | **Baseline comparison** | Run OWASP CRS under ModSecurity (in the Ubuntu VM, WSL, or IIS on Windows; optional) as a comparator on the same web-attack corpus. Compare detection and false positives, and discuss the paranoia-level trade-off. | A table of BankShield vs CRS, which is hard to dismiss | 3 to 4 |

### Standard: industry practice
| ID | Add-on | What to build | Effort |
|---|---|---|---|
| B1 | **Detection-as-code** | Move the 7 rules to YAML (Sigma-style fields: title, logsource, detection, level, ATT&CK tags), a loader, a unit test per rule with positive and negative samples, and a `check` step in CI. Generate an ATT&CK Navigator coverage layer. | 4 to 5 |
| B2 | **Compliance refresh** | Update to NIST CSF 2.0 (`PR.AA`, `GV`, `RS.MA`) and verify PCI DSS v4.0.1 clauses against the official PDF. Add an RBI mapping after reading the actual directions. Add an OWASP API Top 10 mapping per scenario. | 2 to 3 |
| B3 | **Suricata ingestion** | Replay a public pcap through Suricata, read `eve.json`, map alerts to your event schema, and keep `flow_id`. Feed these into correlation as the network-stage signal. | 4 to 5 |
| B4 | **Tamper-evident audit log** | Hash chain with a verify endpoint, plus a signed periodic digest written outside the database. Demo: edit a row, then show verification fail. Rename "immutable" to "tamper-evident". | 2 to 3 |
| B5 | **SOAR playbooks as code** | Declarative playbooks (trigger, steps, approval gate, dry-run, rollback), TTL on quarantines, and a protected allow-list so you can't block yourself or critical services. Track MTTD and MTTR. | 3 to 4 |
| B6 | **BOLA scenario (S6)** | An API-level object-authorization attack (change an account ID) with a detection rule for it. Covers OWASP API1. | 2 |
| B7 | **OCSF export** | Export detections and incidents as OCSF Detection Finding / Incident Finding JSON. A small mapper plus a schema validation test. | 2 to 3 |

### Engineering quality ("secure the security tool")
| ID | Add-on | Notes |
|---|---|---|
| C1 | Threat model of BankShield itself (STRIDE) | The tool is a high-value target. Include log injection, poisoning the event stream, and IP spoofing through `X-Forwarded-For`. |
| C2 | CI security gates | `bandit`, `pip-audit`, `npm audit`, secret scanning. |
| C3 | Alembic migrations, DB-backed blacklist | Already in your plan (P6). |
| C4 | Observability | Structured logs and a metrics endpoint (Prometheus format). Report detection latency percentiles. |
| C5 | Load test | Locust or k6 against ingestion. Report throughput and p95 latency with the IPS on and off. |
| C6 | Reproducibility package | One command to build data, run the evaluation, and regenerate every figure and table. |

### Stretch
| ID | Add-on | Notes |
|---|---|---|
| D1 | ML fraud detector | Isolation Forest vs a supervised model on PaySim or IEEE-CIS, with SHAP explanations and a drift check. Keep it small. |
| D2 | LLM incident summarizer | Turn a correlated chain into a short analyst narrative, as GARNET does. If used, it must be evaluated (accuracy against the ground-truth chain), and never allowed to trigger actions. |
| D3 | Zeek logs as a second network source | Join with Suricata on `flow_id`. |

---

## 4. Research questions for the thesis

- **RQ1.** Does entity-linked temporal correlation reduce analyst workload (alerts per incident) without losing multi-stage campaigns?
  *Metrics:* alert-to-incident ratio, chain recall and precision, time to first incident.
- **RQ2.** Does per-entity accumulated risk (with decay and tactic diversity) detect low-and-slow campaigns that per-event thresholds miss?
  *Metrics:* detection rate versus attack speed, false-quarantine rate.
- **RQ3.** How does BankShield's detection compare with OWASP CRS on the same corpus, and how does evasion normalization change the result?
  *Metrics:* precision, recall, F1, false-positive rate on the held-out test split.

**Threats to validity to state up front:** synthetic attacks written by the author, a single-application domain, regex-based detectors, a lab network rather than production traffic, and corpus selection bias.

**Ethics:** every attack tool runs only against your own local stack. Say so in the thesis.

---

## 5. Suggested priority

1. **Must do:** A1, A2, A3, A4, B1, B2, B4, plus the evaluation work already in the ROADMAP (P0, P1, P2).
2. **Should do:** B3, B5, B6, C1, C2, C5, C6.
3. **If time allows:** B7, C3, C4, D1, D2, D3.

The old ML phase (P3 in the earlier roadmap) becomes D1. The correlation and RBA work replaces it as the main contribution.

## 6. Open items I could not resolve
- ~~Exact text of PCI DSS v4.0.1 10.2, 10.3 and 11.5.1~~ Read 2026-12-27 in a hosted copy, see `docs/13`.
- ~~Which RBI direction applies to your target institution type, and its SOC requirements~~ RBI/DoS/2026-27/410 for commercial banks, read 2026-12-27, see `docs/13`.
- ~~Subcategory-level NIST CSF 1.1 to 2.0 mapping for the ones you cite~~ Read 2026-12-27, see `docs/13`.
- OCSF versus ECS field mapping **[verify]**.
