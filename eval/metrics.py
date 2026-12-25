"""Confusion-matrix metrics. Pure functions, no project imports."""
from math import sqrt


def wilson(k, n, z=1.96):
    """95% Wilson score interval for a proportion k/n. Returns (low, high) or (None, None) if n == 0."""
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)


def _ratio(a, b):
    return round(a / b, 4) if b else None


def summarize(tp, fp, fn, tn):
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else (0.0 if precision is not None and recall is not None else None)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": _ratio(fp, fp + tn),
        "recall_ci95": wilson(tp, tp + fn),
        "fpr_ci95": wilson(fp, fp + tn),
    }
