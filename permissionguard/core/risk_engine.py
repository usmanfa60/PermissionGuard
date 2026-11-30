from collections.abc import Iterable

SCORING_VERSION = "1.0"
WEIGHTS = {"permission": 35, "configuration": 25, "privacy": 20, "indicator": 10, "signing": 10}
LEVELS = ((75, "Critical"), (50, "High"), (25, "Moderate"), (0, "Low"))


def score_findings(findings: Iterable[dict]) -> dict:
    unique = {f.get("rule_id", f.get("title", str(i))): f for i, f in enumerate(findings)}
    totals = {k: 0 for k in WEIGHTS}
    severity_points = {"critical": 10, "high": 7, "medium": 4, "moderate": 4, "low": 1, "info": 0}
    for f in unique.values():
        category = f.get("score_category", f.get("category", "indicator")).lower()
        bucket = next((k for k in WEIGHTS if k in category), "indicator")
        totals[bucket] += severity_points.get(str(f.get("severity", "info")).lower(), 0)
    category_scores = {k: min(v, WEIGHTS[k]) for k, v in totals.items()}
    score = min(sum(category_scores.values()), 100)
    level = next(label for boundary, label in LEVELS if score >= boundary)
    return {
        "score": score,
        "level": level,
        "category_scores": category_scores,
        "scoring_version": SCORING_VERSION,
        "contributing_rules": sorted(unique),
    }
