"""Which tactic can follow which, and the main attack path through linked alerts."""
from typing import Dict, Iterable, List, Optional, Tuple

RECON = "reconnaissance"
AFTER_IMPACT = {"impact", "exfiltration"}


def can_follow(earlier: Optional[str], later: Optional[str]) -> bool:
    """True if an attacker could plausibly do `later` after `earlier`. A rule without a tactic never blocks a link."""
    if earlier is None or later is None or earlier == later:
        return True
    if later == RECON:
        return False
    if earlier == "impact":
        return later in AFTER_IMPACT
    return True


def main_path(nodes: Iterable[Tuple[int, Optional[str]]], links: Iterable[Tuple[int, int, float]]) -> List[int]:
    """The path through the most tactics; on a tie, the one with the smallest time gaps.

    nodes: (id, tactic) in time order. links: (from id, to id, gap in seconds), always forward in time.
    Keeps one best path per node, so it is linear in the number of links but can miss a path that starts worse.
    """
    before: Dict[int, list] = {}
    for source, target, gap in links:
        before.setdefault(target, []).append((source, gap))
    best: Dict[int, tuple] = {}  # id -> (tactics so far, total gap, previous id)
    end = None
    for node, tactic in nodes:
        own = frozenset([tactic]) if tactic else frozenset()
        choice = (own, 0.0, None)
        for source, gap in before.get(node, ()):
            if source in best:
                tactics, total, _ = best[source]
                option = (tactics | own, total + gap, source)
                if (len(option[0]), -option[1]) > (len(choice[0]), -choice[1]):
                    choice = option
        best[node] = choice
        if end is None or (len(choice[0]), -choice[1]) > (len(best[end][0]), -best[end][1]):
            end = node
    path = []
    while end is not None:
        path.append(end)
        end = best[end][2]
    return path[::-1]
