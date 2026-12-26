"""What BankShield does for which control. The only place for this: seed.py, the API and the console use it.

Checked against the original documents on 2026-12-27 (docs/13-compliance-mapping.md has the sources and the reasons).
NIST names are quoted (public domain). PCI DSS and RBI are described in our own words, because their text is not free to copy.
This says which controls the platform helps with. It is not proof that anybody complies with them.
"""
from typing import List, NamedTuple

NIST, PCI, RBI = "NIST CSF 2.0", "PCI DSS v4.0.1", "RBI Cyber Directions 2026"
SUPPORTED, PARTLY, NOT_MET = "supported", "partly", "not met"


class Control(NamedTuple):
    framework: str
    control_id: str
    name: str
    status: str
    mechanism: str            # what BankShield does
    gap: str = ""             # what is missing; required unless supported
    rules: List[str] = []     # detection rules that belong to it


CATALOG = [
    Control(NIST, "PR.AA-03", "Users, services, and hardware are authenticated", SUPPORTED,
            "Password and six-digit code for every console user, a service token for event senders.",
            rules=["BRUTE_FORCE_SUSPECTED", "PASSWORD_SPRAYING_SUSPECTED", "DISTRIBUTED_LOGIN_GUESSING", "IMPOSSIBLE_TRAVEL"]),
    Control(NIST, "PR.AA-05", "Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed", PARTLY,
            "Roles decide who may do what: only managers close incidents and read the audit log.",
            "The roles are fixed in the code, and nobody reviews who has which.", ["PRIVILEGED_ACCESS_ABUSE"]),
    Control(NIST, "PR.PS-04", "Log records are generated and made available for continuous monitoring", SUPPORTED,
            "The bank sends an event for every request, and BankShield analyses each one when it arrives."),
    Control(NIST, "DE.CM-03", "Personnel activity and technology usage are monitored to find potentially adverse events", PARTLY,
            "Staff access to many customer records and refused admin requests raise alerts.",
            "Only what the bank application reports, not workstations or databases.", ["INSIDER_BULK_ACCESS", "PRIVILEGED_ACCESS_ABUSE"]),
    Control(NIST, "DE.CM-09", "Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events", PARTLY,
            "Requests to the bank application are searched for attacks, also when they are encoded.",
            "The application only. No hardware, operating systems or runtime environments.",
            ["SQL_INJECTION_INDICATOR", "COMMAND_INJECTION_EXPLOIT", "PATH_TRAVERSAL_INDICATOR", "NETWORK_RECON_SCANNER"]),
    Control(NIST, "DE.AE-02", "Potentially adverse events are analyzed to better understand associated activities", SUPPORTED,
            "Rules with time windows, and risk that adds up per user, address and account.", rules=["ACCUMULATED_RISK"]),
    Control(NIST, "DE.AE-03", "Information is correlated from multiple sources", PARTLY,
            "Alerts that share a user, address, session or account within a time window become one incident.",
            "All events come from one kind of source, the bank application."),
    Control(NIST, "DE.AE-08", "Incidents are declared when adverse events meet the defined incident criteria", SUPPORTED,
            "An alert with a risk score of 60 or more, or enough accumulated risk, opens an incident."),
    Control(NIST, "RS.MA-02", "Incident reports are triaged and validated", SUPPORTED,
            "Incidents pass through fixed states from NEW to CLOSED; only a manager can resolve or close one."),
    Control(NIST, "RS.AN-06", "Actions performed during an investigation are recorded, and the records' integrity and provenance are preserved", PARTLY,
            "Status changes, notes, closed alerts, blocks and releases are in the audit log, which is chained and signed.",
            "Only that a note was added is protected, not its text."),
    Control(NIST, "RS.MI-01", "Incidents are contained", PARTLY,
            "The address of a repeated attacker is blocked automatically for a limited time. The bank can refuse it too.",
            "At the bank this is off by default and starts a few seconds late. An attacker with a new address gets through, and accounts are not blocked."),

    Control(PCI, "6.4.2", "Automatic protection of public web applications against attacks", PARTLY,
            "Web attacks raise alerts at once.",
            "The requirement asks for a tool in front of the application. BankShield reads the events afterwards.",
            ["SQL_INJECTION_INDICATOR", "COMMAND_INJECTION_EXPLOIT", "PATH_TRAVERSAL_INDICATOR"]),
    Control(PCI, "8.2.8", "New login after 15 idle minutes", NOT_MET,
            "A session ends 60 minutes after its last contact with the server, and always after 8 hours.",
            "The limit is longer, and an open page keeps the session alive although nobody uses it."),
    Control(PCI, "8.3.4", "Lockout after at most 10 wrong attempts, for at least 30 minutes", NOT_MET,
            "After 5 wrong passwords per user and address, or 5 wrong codes per user, more attempts are refused.",
            "Only for up to 5 minutes, and passwords can still be tried from another address."),
    Control(PCI, "8.5.1", "Multi-factor login that cannot be replayed or bypassed", SUPPORTED,
            "Password and code are both needed, a code works once, and there is no switch to turn it off."),
    Control(PCI, "10.2.1.3", "Reading the audit log is itself logged", PARTLY,
            "Each reading and each check in the console is recorded with user, time and address.",
            "Reading it directly in the database or on the server leaves no record."),
    Control(PCI, "10.2.1.4", "Refused access attempts are logged", PARTLY,
            "Failed logins and requests refused because of the role are in the audit log. Refused requests at the bank arrive as events.",
            "Requests without a valid login, from a blocked address or after too many attempts are not recorded.", ["PRIVILEGED_ACCESS_ABUSE"]),
    Control(PCI, "10.3.4", "Changes to existing audit logs are noticed and raise an alert", PARTLY,
            "Every row is chained to the one before and signed outside the database, and a check every 10 minutes warns managers in the console about a change.",
            "There is no message outside the console and the server log. Changes to the log files of the server are not noticed."),
    Control(PCI, "10.4.1.1", "Logs are reviewed automatically", PARTLY,
            "Every event of the bank is analysed automatically.", "BankShield's own audit log is not reviewed."),
    Control(PCI, "11.5.1", "Intrusion detection or prevention in the network", PARTLY,
            "Attacks are recognised in application events and staff see the alerts.",
            "It does not look at network traffic, which is what the requirement is about.",
            ["SQL_INJECTION_INDICATOR", "NETWORK_RECON_SCANNER", "NETWORK_RECON_ACTIVITY"]),

    Control(RBI, "Para 93-95", "Audit trails that are detailed enough for audits and as evidence", PARTLY,
            "Logins, incident, alert and blocking actions, refused requests and reading the audit log are recorded with user, time, address and result.",
            "Who looked at which events or incidents is not recorded."),
    Control(RBI, "Para 96", "Regular monitoring of audit trails and system logs", PARTLY,
            "Events of the bank are analysed as they arrive.", "Logs of operating systems and databases are not collected."),
    Control(RBI, "Para 110", "Multi-factor login for privileged users of critical systems", SUPPORTED, "Required for every console account."),
    Control(RBI, "Para 112-113", "Few invalid logins, and watching for unusual login patterns", PARTLY,
            "Limits on wrong attempts, and rules for guessing, spraying and impossible travel.",
            "Unused accounts are not switched off.", ["BRUTE_FORCE_SUSPECTED", "PASSWORD_SPRAYING_SUSPECTED", "DISTRIBUTED_LOGIN_GUESSING", "IMPOSSIBLE_TRAVEL"]),
    Control(RBI, "Para 182", "Cyber incidents reported to RBI within six hours of detection", NOT_MET,
            "Incidents carry the time they were first seen.", "There is no reporting function and no reminder of the deadline."),
    Control(RBI, "Para 209", "Risk-based monitoring of transactions", PARTLY,
            "Rules for large, fast, split and collected transfers, with risk per account.",
            "Fixed rules for one channel, not all channels of a bank.",
            ["TRANSACTION_ANOMALY_HIGH_VALUE", "TRANSACTION_VELOCITY_BURST", "STRUCTURING_SUSPECTED", "MULE_FAN_IN_SUSPECTED"]),
    Control(RBI, "Para 215", "Security operations centre: collect, store and correlate logs and raise alerts", PARTLY,
            "Events are stored, correlated over time and turned into alerts and incidents.",
            "One kind of source, and no team that watches it around the clock."),
]
