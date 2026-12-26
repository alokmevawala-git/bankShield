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
    use_tactic_order: bool = True


ACTIVE = CorrelationConfig()
