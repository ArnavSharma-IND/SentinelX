import math
from typing import Iterable


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)


def compute_classification_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, float]:
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
    }


def compute_brier_and_ece(y_true: list[int], y_prob: list[float], n_bins: int = 5) -> dict[str, float]:
    if not y_true:
        return {"brier_score": 0.0, "ece": 0.0}
    n = len(y_true)
    brier = sum((p - y) ** 2 for y, p in zip(y_true, y_prob)) / n

    ece = 0.0
    for b in range(n_bins):
        lo, hi = b / n_bins, (b + 1) / n_bins
        bucket = [(y, p) for y, p in zip(y_true, y_prob) if (lo <= p < hi) or (b == n_bins - 1 and p == 1.0)]
        if not bucket:
            continue
        acc = sum(y for y, _ in bucket) / len(bucket)
        conf = sum(p for _, p in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(acc - conf)

    return {"brier_score": round(brier, 4), "ece": round(ece, 4)}


def compute_abstention_metrics(abstained: Iterable[bool], errors_when_answered: Iterable[bool]) -> dict[str, float]:
    abs_list = list(abstained)
    err_list = list(errors_when_answered)
    total = len(abs_list)
    if total == 0:
        return {"abstention_rate": 0.0, "selective_risk": 0.0}
    abs_count = sum(1 for a in abs_list if a)
    answered = [e for a, e in zip(abs_list, err_list) if not a]
    selective_risk = (sum(1 for e in answered if e) / len(answered)) if answered else 0.0
    return {
        "abstention_rate": round(abs_count / total, 4),
        "selective_risk": round(selective_risk, 4),
    }
