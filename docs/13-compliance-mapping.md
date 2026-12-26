# 13 - Compliance Mapping

BankShield helps with some controls of three frameworks. This is **not** a claim that it, or a bank that uses it, complies with them: nobody has audited it, and the demo bank holds no real card data. The list itself, with what is missing for each control, is in `backend/app/services/grc_catalog.py` and on the GRC page of the console.

## Sources, read on 2026-12-27

| Framework | Document | How it was read |
| :--- | :--- | :--- |
| NIST CSF 2.0 | [NIST CSWP 29](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf), February 2024, Appendix A. Changes since 1.1: [Core with withdrawn elements](https://www.nist.gov/document/nist-csf-20-core-withdrawn-csf-11-elements) | Original from NIST |
| PCI DSS v4.0.1 | Requirements and Testing Procedures, June 2024, PCI Security Standards Council | A [copy hosted by Middlebury College](https://www.middlebury.edu/sites/default/files/2025-01/PCI-DSS-v4_0_1.pdf), because the council asks for a licence agreement first. **Compare the clause numbers with the original before citing them in the thesis** |
| RBI | [Commercial Banks: Cybersecurity, Technology: Risk, Resilience and Assurance Framework Directions, 2026](https://rbi.org.in/scripts/NotificationUser.aspx?Id=13643&Mode=0), RBI/DoS/2026-27/410, 31 July 2026, version of 1 October 2026 | Text on the RBI website |

**Which RBI rule applies.** The 2026 directions apply to commercial banks (not to small finance banks, payments banks and local area banks) and took effect on 31 July 2026. Paragraph 230 repeals the earlier directions on cybersecurity and IT governance for these banks. The well-known Master Direction of 7 November 2023 (RBI/2023-24/107) should therefore no longer be cited for them. The itemised list of repealed circulars could not be opened, so its entry there is not confirmed.

## What was wrong before

| Before | Problem | Now |
| :--- | :--- | :--- |
| `PR.AC-1` | CSF 1.1. In 2.0 it is part of `PR.AA-01` and `PR.AA-05` | `PR.AA-03`, which is about authentication |
| `PR.AC-4` | CSF 1.1, moved | `PR.AA-05` |
| `DE.AE-1` | CSF 1.1, now part of `ID.AM-03` (known data flows), which BankShield does not do | `DE.AE-02`, `DE.AE-03`, `DE.AE-08` |
| `RS.AN-1` | CSF 1.1, now part of `RS.MA-02` | `RS.MA-02` |
| `RS.RP` (interview notes) | CSF 1.1, now part of `RS.MA-01` | `RS.MA` |
| PCI DSS `11.4` as intrusion detection | In v4.0.1 this is penetration testing | `11.5.1`, partly |
| PCI DSS `10.2.1` | Correct number, but too broad | The parts that apply: `10.2.1.3` and `10.2.1.4` |
| Every control marked "Implemented" | Not true | Supported, partly or not met, with the reason |

## Not met

- **PCI DSS 8.2.8 and 8.3.4:** idle sessions and lockouts are more generous than the standard allows.
- **RBI paragraph 182:** no support for reporting an incident within six hours.

## Changed by P6.7

Reading the audit log, refused requests, notes and closed alerts are now recorded (`backend/tests/test_audit_coverage.py`). `10.2.1.3` went from "not met" to "partly", because reading the log directly in the database still leaves no record. `10.2.1.4` and RBI paragraphs 93 to 95 stay "partly", each with a smaller gap.

## Changed by G58

`RS.MI-01` (incidents are contained) stays "partly". The demo bank can now refuse blocked addresses itself, but only if this is switched on, a few seconds late, and only by address (`docs/11`, Blocking at the bank).

## Changed by G49

PCI DSS `10.3.4` stays "partly". A changed audit log now raises a warning for managers by itself, but only in the console and the server log (`docs/06`, Tamper Evidence).
