"""ATT&CK tactic and technique of every rule (P3.4). The correlation engine (P4) orders detections by tactic.

Each technique belongs to the tactic given here in MITRE's own catalogue (checked on attack.mitre.org, 2026-12-26).
The tag depends only on the rule, so it is looked up by rule name and not stored with each detection.
"""
from typing import NamedTuple


class AttackTag(NamedTuple):
    tactic: str
    technique: str


ATTACK_TAGS = {
    "BRUTE_FORCE_SUSPECTED": AttackTag("credential-access", "T1110"),
    "PASSWORD_SPRAYING_SUSPECTED": AttackTag("credential-access", "T1110.003"),
    "DISTRIBUTED_LOGIN_GUESSING": AttackTag("credential-access", "T1110"),
    "IMPOSSIBLE_TRAVEL": AttackTag("initial-access", "T1078"),
    "SQL_INJECTION_INDICATOR": AttackTag("initial-access", "T1190"),
    "PRIVILEGED_ACCESS_ABUSE": AttackTag("privilege-escalation", "T1548"),
    "TRANSACTION_ANOMALY_HIGH_VALUE": AttackTag("impact", "T1657"),
    "TRANSACTION_VELOCITY_BURST": AttackTag("impact", "T1657"),
    "STRUCTURING_SUSPECTED": AttackTag("impact", "T1657"),
    "MULE_FAN_IN_SUSPECTED": AttackTag("impact", "T1657"),
    "INSIDER_BULK_ACCESS": AttackTag("collection", "T1530"),
    "COMMAND_INJECTION_EXPLOIT": AttackTag("execution", "T1059"),
    # Reading files through traversal. T1083 (file discovery) belongs to the discovery tactic, so it does not fit here.
    "PATH_TRAVERSAL_INDICATOR": AttackTag("collection", "T1005"),
    "NETWORK_RECON_SCANNER": AttackTag("reconnaissance", "T1595.002"),
    "NETWORK_RECON_ACTIVITY": AttackTag("reconnaissance", "T1595"),
    "NETWORK_RECON_FUZZING": AttackTag("reconnaissance", "T1595.003"),
}
