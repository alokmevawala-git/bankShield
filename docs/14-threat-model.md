# 14 - Threat Model (STRIDE)

What an attacker could try against BankShield itself, what stops it, which test shows that, and what is still open. Written on 2026-12-27 by the author of the platform; nobody else has reviewed it.

**STRIDE** sorts threats into six kinds: **S**poofing (pretending to be someone), **T**ampering (changing data), **R**epudiation (denying an action), **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

## Scope

```mermaid
flowchart LR
    Internet[Bank customer or attacker] --> Bank[Demo bank]
    Bank -- events, service token --> API[BankShield server]
    Staff[Analyst, manager] --> Console[Console in the browser]
    Console -- login and session --> API
    API --> DB[(PostgreSQL)]
    API -- signatures --> File[Digest file]
    Admin[Person at the server] --> API
```

| Who | What they can do |
| :--- | :--- |
| Attacker of the bank | Sends any request to the bank, and so chooses much of the text in the events |
| Stranger on the network | Reaches the BankShield server, has no account and no token |
| Analyst | Has an account and may be dishonest |
| Someone with write access to the database | Can change every table |

**Not covered:** someone who controls the BankShield server itself (they have all keys), the operating system, the network, physical access, and the deliberate weaknesses of the demo bank. All setups run on one computer or an isolated VM, never on the internet.

"Open" names the gap in `improvement/PROGRESS.md` where there is one. The test names are functions in `backend/tests`, `demobank/tests` or `attacks/tests`; `test_every_test_named_in_the_threat_model_exists` checks that they exist.

## 1. Demo bank and its events

| | Threat | Defence | Test | Open |
| :--- | :--- | :--- | :--- | :--- |
| S | Attacker makes the bank report another address (`X-Forwarded-For`) | The bank reports only the address that connected | `test_the_bank_does_not_let_a_client_choose_its_address` | Many attackers behind one address look like one |
| T | Attack hidden behind padding, encoding or in a parameter name | Requests that cannot be reported in full are refused; rules read all text, decoded | `test_a_request_too_large_to_report_is_refused_and_reported`, `test_attacker_cannot_hide_a_payload`, `test_an_attack_is_seen_wherever_it_is_in_the_event` | Some command injection forms are still missed (G20) |
| R | Attack leaves no event | Every request except the health check becomes an event, also refused and crashed ones | `test_event_types`, `test_unhandled_error_is_recorded_and_a_broken_sender_does_not_break_the_bank` | Waiting events are lost if the bank restarts during an outage |
| I | Passwords or tokens end up in events | They are never sent | `test_no_secrets_in_events`, `test_no_secrets_in_the_event_of_a_refused_request` | Other personal data in a query is sent as it is |
| D | BankShield is slow or down and drags the bank along | Events are sent in the background, wait and are sent again, never twice | `test_sender_waits_for_bankshield_and_keeps_the_order`, `test_sender_never_repeats_an_event_that_may_have_arrived` | After 10,000 waiting events, new ones are dropped and counted |
| E | SQL injection at the bank reaches BankShield's data | Own database and own database user without rights on BankShield | `test_refuses_any_other_database` | The missing rights are set by the setup scripts; no test checks them |

## 2. Ingestion of events

| | Threat | Defence | Test | Open |
| :--- | :--- | :--- | :--- | :--- |
| S | Stranger sends invented events | Service token, compared in constant time; without a configured token nothing is accepted | `test_only_the_service_token_can_send_events`, `test_without_a_configured_token_nothing_is_accepted` | One token for all senders. Who steals it can invent any event |
| T | Wrong dates or strange values disturb rules or the console | Impossible dates are replaced, unusable values refused | `test_an_impossible_date_harms_nothing`, `test_values_that_would_break_the_console_are_refused` | A wrong but possible date is believed |
| R | Forged lines in the server log | Hidden characters are written out | `test_a_message_or_error_cannot_start_a_new_log_entry` | Events are not signed. Someone with write access to the database can change them unnoticed |
| I | The token is used to read data | It opens only sending events and fetching the blocked addresses with their ends. Errors do not repeat the input | `test_the_service_token_cannot_read_anything`, `test_the_service_token_opens_only_two_requests`, `test_the_block_list_holds_only_active_addresses_and_their_end`, `test_an_error_does_not_repeat_the_input` | Who steals the token can see which addresses are blocked. No TLS: the token crosses the network readable if bank and server are on different machines |
| D | Flood of events or huge events | 100 events per second and address, 64 KB per request | `test_rate_limit_answers_429_and_stores_nothing`, `test_body_size_limit_is_exact`, `test_hostile_input_does_not_stall_the_rules` | Real capacity not measured before P8.5 (G36, G50) |
| E | Input that crashes a rule switches the detection off | The other rules go on, and an alert reports the crash | `test_a_crashing_rule_does_not_stop_the_others_and_is_reported` | |

## 3. Login and sessions

| | Threat | Defence | Test | Open |
| :--- | :--- | :--- | :--- | :--- |
| S | Guessed or stolen password | Second factor for everyone, limits on wrong attempts | `test_later_logins_need_a_new_code`, `test_passwords_cannot_be_guessed_fast`, `test_codes_cannot_be_guessed_fast` | Whoever logs in first sets up the second factor. A fake login page can pass a code on. The lockout is shorter than PCI DSS asks (G59, accepted) |
| S | Stolen session | Access token 15 minutes, refresh token works once, a second use ends the session | `test_a_refresh_token_works_once_and_a_second_use_ends_the_session`, `test_the_refresh_token_is_out_of_reach_for_scripts` | An access token works up to 15 minutes after logout. Sessions may idle 60 minutes (G59, accepted) |
| T | Forged login token | Signed; the server does not start with the old public key | `test_tokens_cannot_be_used_for_something_else`, `test_the_server_does_not_start_with_a_weak_key` | |
| R | User denies a login | Successes and failures are recorded | `test_a_strange_login_name_is_refused_and_recorded`, `test_wrong_password_and_unknown_user_look_the_same` | Refusals after too many attempts are not recorded, on purpose |
| I | Finding out which users exist | Same answer, and the same work is done | `test_wrong_password_and_unknown_user_look_the_same` | |
| D | Locking an analyst out by failing logins | The limit counts per user and address | `test_passwords_cannot_be_guessed_fast` | Someone at the same address can block a login for 5 minutes |
| E | Disabled user goes on working | Account and role are read from the database for every request | `test_a_disabled_user_cannot_log_in_nor_go_on` | |

## 4. Console and its API

| | Threat | Defence | Test | Open |
| :--- | :--- | :--- | :--- | :--- |
| S | Another website uses the session of a logged-in analyst | The cookie is not sent by other sites, and the access token is only in the memory of the page | `test_the_refresh_token_is_out_of_reach_for_scripts` | No `Content-Security-Policy` or frame headers |
| T | HTML or invisible characters in events trick the analyst | React shows text only, hidden characters are made visible | Checked in the browser (P6.5); no automatic test | |
| R | Analyst denies closing an alert, adding a note or changing a status | Recorded with user, time and address, together with the action | `test_closing_an_alert_is_recorded_once`, `test_a_note_is_recorded_without_its_text`, `test_actions_name_the_address_of_the_person`, `test_no_action_without_its_record` | The text of a note can be changed in the database unnoticed |
| R | A new function forgets its record | A test fails until somebody decides about it | `test_every_request_that_changes_something_was_thought_about` | |
| I | Analyst reads the audit log, or a manager reads it secretly | Role check; readings and refusals are recorded | `test_a_refused_request_is_recorded`, `test_reading_the_audit_log_is_recorded` | Reading events and incidents is not recorded. No TLS: the traffic is readable on a shared network |
| D | Unusual input breaks a page | Limits on size and number of rows | `test_the_limit_holds_for_every_endpoint_and_needs_no_login` | A NUL character in a note or filter gives the sender HTTP 500, nobody else (G62) |
| E | Analyst approves their own work | Only managers resolve or close incidents, and refusals are recorded | `test_incident_state_machine_rbac`, `test_a_refused_approval_is_recorded` | An analyst can close alerts alone. Roles are never reviewed |

## 5. Detection and blocking

| | Threat | Defence | Test | Open |
| :--- | :--- | :--- | :--- | :--- |
| S | Attacker gets an innocent address blocked | Two events with alerts are needed. Addresses that five or more people used while logged in, and the allow-list, are never blocked | `test_one_event_never_blocks_an_address`, `test_a_shared_address_is_never_blocked`, `test_an_address_of_many_active_customers_is_never_blocked`, `test_allow_list_is_never_blocked` | Small shared addresses: 0.0 to 0.2 wrong blocks per lab run, before five customers were seen there (G41). With the bank's block list on, these customers cannot reach the bank either |
| S | Failed logins with someone else's name raise that user's risk | It can open a ticket but never blocks | `test_weak_signals_alone_never_block` | Costs the analysts time (G43) |
| T | Attacker avoids the rules by going slowly or from many addresses | Weak signals add up over weeks | `test_different_weak_signals_add_up`, `test_slow_guessing_opens_one_ticket` | An attacker with five accounts avoids the block (G56); typed names do not help (`test_typed_names_do_not_protect_an_attacker`, `test_a_login_that_crashes_is_not_reported_as_a_logged_in_user`). **An attacker who knows the limits stays below them:** with every step just under its limit and at low speed, 2 of 5 attacks were found in the lab. A very wide and slow spray is not found at all (G24, `lab/results/p8_adaptive.md`) |
| R | Automatic block without a reason | Reason and alert are in the audit log and the incident | `test_repeated_attacks_escalate_and_block` | |
| I | Attacker learns that a rule crashed | The public health check does not say so | None, found by reading (`docs/12`) | A blocked client is told that it is blocked |
| D | Database failure opens the door or stops everything | Known attackers stay blocked, others pass; the last list stays in memory | `test_known_attackers_stay_blocked_and_unknown_clients_get_through`, `test_the_server_does_not_start_without_the_block_list` | The list is in memory, for one server process (G11). An analyst can block a colleague's address |
| D | A customer blocked by mistake renews the block by trying again | Refused logins and admin pages count as ordinary requests | `test_a_customer_who_goes_on_trying_while_blocked_gets_no_new_alerts` | Requests that look like an attack still renew it |
| E | Blocked attacker continues at the bank | The bank fetches the block list and refuses these addresses, also while BankShield is down (`DEMOBANK_BLOCKLIST`) | `test_a_blocked_attacker_is_refused_by_the_bank_and_customers_are_not`, `test_another_spelling_does_not_avoid_the_block`, `test_after_a_failure_the_last_list_stays_and_one_warning_is_logged` | **Off by default.** The first attacks get through, the list is up to 5 seconds old, and a new address avoids it. Not measured live |

## 6. Database and audit log

| | Threat | Defence | Test | Open |
| :--- | :--- | :--- | :--- | :--- |
| T | Audit rows changed, deleted, added or rebuilt | Hash chain, and signatures outside the database | `test_an_edited_row_is_found_whatever_was_edited`, `test_a_deleted_row_is_found`, `test_rebuilding_the_whole_chain_is_found`, `test_cutting_off_the_newest_rows_is_found`, `test_the_thread_finds_a_change_by_itself` | Noticed at the next automatic check, up to 10 minutes later. File and key are on the same machine (G48). Other tables are not protected |
| R | A change is undone, or the check made to crash, to hide it | The warning stays until the server is restarted; a crash is reported like a break | `test_a_change_is_reported_once_and_stays_visible_after_it_was_undone`, `test_a_check_that_crashes_is_an_alarm` | Unnoticed if it is undone before the next check. No email, so someone must look at the console or the server log |
| R | Code writes a record around the chain | The database refuses rows without a hash | `test_a_writer_that_goes_around_the_chain_is_refused` | Someone with write access can calculate a hash; the missing signature then shows it |
| I | Secrets in the audit log or a stolen database | No passwords in records. Passwords are hashed, app secrets encrypted, of session tokens only hashes | `test_zero_credential_audit_sanitization`, `test_the_secret_is_encrypted_with_the_login_key` | Events and incidents are stored readable |
| D | Stranger fills the audit log | Requests without a valid login write nothing, and wrong passwords are limited | `test_strangers_cannot_write_into_the_log`, `test_many_users_from_one_address_are_limited` | A logged-in user can fill it, under their own name. Old rows are never removed |
| E | SQL injection in BankShield | All queries use bound parameters | None of its own; the attack texts of the other tests are stored as text | The application's database user owns the audit table, so it could change rows |

## 7. Setup and keys

| | Threat | Defence | Test | Open |
| :--- | :--- | :--- | :--- | :--- |
| S | Known demo passwords | Marked as demo values; the second factor is needed too | `test_first_login_sets_up_the_second_factor` | The console and database passwords are public. Until each account has been set up, whoever is first gets in |
| T | Weak or public keys | The setup creates random keys, and weak ones are refused | `test_the_command_replaces_only_a_weak_key_and_never_prints_it`, `test_short_tokens_are_rejected` | `AUDIT_SIGNING_KEY` cannot be replaced |
| R | Reset of a second factor goes unnoticed | It is recorded | `test_reset_after_a_lost_phone` | The record cannot say which person at the server did it |
| I | Keys end up in the public repository | `.env` files are ignored by Git, commands never print keys | `test_the_key_is_created_once_and_never_printed` | Keys are readable text in `backend/.env` |
| D | Setup leaves the database out of date | The server refuses to start | `test_new_database_matches_the_models` | |
| E | The weak demo bank is reachable from outside | It listens on this computer only and refuses public addresses. Attack scripts refuse other targets | `test_binds_to_loopback_by_default`, `test_refuses_wide_or_public_addresses`, `test_safe_target_guard` | `BIND_HOST=0.0.0.0` would expose BankShield itself; only the demo bank refuses that address |
| E | A library with a known weakness | Fixed versions in the lock files, and a scan at every push (section 8) | The `security` job in `.github/workflows/ci.yml` | Two flaws without a fix, neither reachable here (G65) |

## 8. Automatic scans

At every push, CI runs three scans. Any finding makes the job fail.

| Scan | Looks for | Result on 2026-12-27 |
| :--- | :--- | :--- |
| `bandit` | Unsafe Python code, medium and high severity | 24 findings. 20 requests of the simulations had no time limit: fixed. 4 are marked in the code with a reason: two intended weaknesses of the demo bank, a download from fixed addresses, and a cache file we write ourselves |
| `pip-audit` | Python libraries with known flaws | 2 flaws in 2 libraries, neither with a fixed version, see below |
| `npm audit` | Console libraries with known flaws | 3 (`vite` critical, `axios` and `follow-redirects` high): updated, now 0 |

**The two exceptions**, which `pip-audit` is told to ignore:
- `PYSEC-2026-4298` in `python-jose`: an attacker can sign tokens with a public key if the server accepts several signing methods. BankShield accepts only HS256 and has no public key for logins (`test_tokens_cannot_be_used_for_something_else`).
- `PYSEC-2026-1325` in `ecdsa`: the time of a signature can reveal the key. `python-jose` installs this library, but BankShield never signs with it.

Found by hand while looking at the `vite` flaw: `npm run dev` without our start scripts opened the development server to the whole network. It now listens on this computer only.

Not checked by the scans: findings of low severity (22, all looked at and harmless: random numbers for test data, starting `git`, words that look like passwords), the test code, the shell scripts, and flaws that nobody has reported yet.

## The most important open points

1. Blocking stops an attack on the bank only if `DEMOBANK_BLOCKLIST` is on, and then only from the blocked address and after the first attacks (G56).
2. Server, keys and audit signatures are on one machine (G48).
3. There is no TLS. That is acceptable only on one computer or an isolated network.
4. The block list and all counters are in the memory of one process (G11).
