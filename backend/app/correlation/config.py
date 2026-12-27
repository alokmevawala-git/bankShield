"""Two versions of the correlation rules. Version 1 is the one of the final evaluation (P8) and stays as it is.
Version 2 adds knowledge about banking (P8.7). CORRELATION_VERSION in backend/.env chooses. The risk score always uses version 1."""
from dataclasses import dataclass


@dataclass(frozen=True)
class CorrelationConfig:
    # Tuned on development campaigns (lab/results/correlation.md).
    window_hours: float = 72       # longest silence between two linked alerts
    weak_merge_entities: int = 2   # different weak entities that two incidents must share before they are merged
    # Fixed by design, not tuned
    max_span_days: float = 30
    shared_ip_users: int = 5       # so many users logged in from one address: an office or carrier, not one person
    # Switches for the ablation study
    kinds: tuple = ("event", "session", "user", "ip", "account")
    use_strength: bool = True      # False: every shared entity counts as strong
    use_tactic_order: bool = True  # False: the order is still shown, but no longer keeps alerts apart
    # Version 2 (app/correlation/banking.py). All off in version 1
    split_owner: bool = False      # the owner of an account and somebody else using it are two people
    victims_apart: bool = False    # people who pay the same collecting account do not connect its case with another one
    spray_overlap: int = 0         # addresses that tried this many of the same users belong to one password spray. 0: off
    follow_money: bool = False     # money that arrives in an account and is sent on belongs to one case


V1 = ACTIVE = CorrelationConfig()
V2 = CorrelationConfig(use_tactic_order=False, split_owner=True, victims_apart=True, spray_overlap=2, follow_money=True)
VERSIONS = {1: V1, 2: V2}
