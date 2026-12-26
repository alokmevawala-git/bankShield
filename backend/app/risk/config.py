from dataclasses import dataclass


@dataclass(frozen=True)
class RiskConfig:
    # Chosen on development campaigns (lab/results/risk_tuning.md).
    half_life_hours: float = 336
    ticket: float = 70           # a weak-signal score this high opens a ticket. One alert scores about the same
    escalate: float = 140        # the incident becomes CRITICAL
    quarantine: float = 140      # the address is blocked, if quarantine_alerts is met too
    # Fixed by design, not tuned
    shared_ip_days: float = 30   # no automatic block if 5 or more people used the address while logged in, in this time
    quarantine_alerts: int = 2   # alerts from this many different events: never block on one event or on weak signals
    diversity: float = 0.25      # each further tactic adds this share of the score
    max_extra_tactics: int = 3
    min_tactic_points: float = 5 # a tactic that has faded below this no longer counts
    chain: float = 10            # points for each further tactic that the incident shows on other entities


ACTIVE = RiskConfig()
