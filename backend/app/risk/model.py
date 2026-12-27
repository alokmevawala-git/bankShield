"""The score itself: plain arithmetic without a database, so that the lab evaluates exactly what runs in production.

Points fade by half every `half_life_hours`. All points fade at the same rate, so a sum per rule and one time are enough:
no history has to be read again, and events that arrive late give the same result.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Optional


@dataclass
class State:
    as_of: Optional[datetime] = None                        # newest event so far; all points are as of this time
    sources: Dict[str, dict] = field(default_factory=dict)  # rule -> {"tactic", "points", "count"}
    chain: float = 0.0
    alert_events: int = 0                                   # different events that raised an alert


def fade(state: State, moment: datetime, config) -> None:
    """Bring the state forward to `moment`. An older moment changes nothing."""
    if state.as_of is None or moment <= state.as_of:
        state.as_of = state.as_of or moment
        return
    factor = _factor(moment - state.as_of, config)
    state.sources = {rule: {**s, "points": s["points"] * factor} for rule, s in state.sources.items() if s["points"] * factor >= 0.1}
    state.chain *= factor
    state.as_of = moment
    if not state.sources:
        state.alert_events = 0


def _factor(gap, config) -> float:
    return 0.5 ** (gap.total_seconds() / 3600 / config.half_life_hours)


def add(state: State, moment: datetime, rule: str, tactic: Optional[str], points: float, is_alert: bool, chain_tactics: int, config, repeats: bool = True) -> None:
    """One contribution of one event. chain_tactics: tactics of the incident that were not seen on this entity.
    repeats: False: the same rule again renews its points instead of adding to them, so that only different rules add up."""
    fade(state, moment, config)
    factor = _factor(state.as_of - moment, config)  # below 1 only for an event that arrives late
    old = state.sources.get(rule, {"tactic": tactic, "points": 0.0, "count": 0})
    total = old["points"] + points * factor if repeats else max(old["points"], points * factor)
    state.sources[rule] = {"tactic": tactic, "points": total, "count": old["count"] + 1}
    state.chain = max(state.chain, config.chain * min(chain_tactics, config.max_extra_tactics) * factor)
    state.alert_events += is_alert


def breakdown(state: State, config) -> dict:
    """The score and its three parts."""
    total = sum(s["points"] for s in state.sources.values())
    per_tactic: Dict[str, float] = {}
    for s in state.sources.values():
        if s["tactic"]:
            per_tactic[s["tactic"]] = per_tactic.get(s["tactic"], 0.0) + s["points"]
    tactics = sorted(t for t, p in per_tactic.items() if p >= config.min_tactic_points)
    diversity = total * config.diversity * min(max(len(tactics) - 1, 0), config.max_extra_tactics)
    return {"accumulated": total, "tactic_diversity": diversity, "chain_context": state.chain,
            "score": total + diversity + state.chain, "tactics": tactics}


LEVELS = ("NONE", "TICKET", "ESCALATE", "QUARANTINE")


def level(score: float, config) -> str:
    return LEVELS[(score >= config.ticket) + (score >= config.escalate) + (score >= config.quarantine)]
