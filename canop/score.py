"""Turn findings into a security score from 0 to 100, and a grade from A+ to F.

Every finding adds risk points for its severity. Each severity counts three times as much
as the one below it, and findings that are less certain count for less:

    CRITICAL 27, HIGH 9, MEDIUM 3, LOW 1
    confidence: HIGH all of it, MEDIUM two thirds, LOW one third

Repeats of one kind of problem usually share a cause and a fix, so the second one counts
half, the third one a third, and so on. The points are then weighed against an allowance:

    score = 100 * allowance / (allowance + risk points)

The allowance is 36 points for up to 1,000 lines of code, and 36 more each time the code is
ten times larger. The score therefore drops quickly at first and slowly later. It never
reaches 0, so fixing something still shows in a project with many problems.

Much harmless code must not hide a serious problem, so the worst one limits the score:
CRITICAL to 64 (D), HIGH to 79 (C), MEDIUM to 89 (B), and anything else to 99 (A).
"""

import math
from typing import Dict, Iterable, List, Tuple

_POINTS = {"CRITICAL": 27, "HIGH": 9, "MEDIUM": 3, "LOW": 1, "INFO": 0}
_CERTAINTY = {"HIGH": 1.0, "MEDIUM": 2 / 3, "LOW": 1 / 3}
_LIMITS = {"CRITICAL": 64, "HIGH": 79, "MEDIUM": 89}
_ALLOWANCE = 36
_ALLOWANCE_LINES = 1000
_GRADES = (
    (100, "A+", "no problems found"),
    (90, "A", "good"),
    (80, "B", "fair"),
    (65, "C", "needs attention"),
    (50, "D", "at risk"),
    (0, "F", "high risk"),
)


def security_score(findings: Iterable[dict], lines: int) -> int:
    """Return the score of ``lines`` lines of code. 100 means that nothing was found."""
    points = _risk_points(findings)
    risk = sum(value for _, value in points)
    if not risk:
        return 100
    size = max(1.0, lines / _ALLOWANCE_LINES)
    allowance = _ALLOWANCE * (1 + math.log10(size))
    # A finding that is probably not real does not limit the score.
    limits = [
        _LIMITS.get(finding["severity"], 99)
        for finding, value in points
        if value and finding["confidence"] != "LOW"
    ]
    score = round(100 * allowance / (allowance + risk))
    return max(1, min(score, 99, *limits))


def security_grade(score: int) -> str:
    return next(grade for lowest, grade, _ in _GRADES if score >= lowest)


def grade_meaning(grade: str) -> str:
    """Describe a grade in a few words."""
    return next(meaning for _, name, meaning in _GRADES if name == grade)


def score_breakdown(findings: Iterable[dict]) -> List[dict]:
    """List the kinds of problems, worst first, with their share of the risk in percent."""
    groups: Dict[Tuple[str, str], List[float]] = {}
    for finding, points in _risk_points(findings):
        groups.setdefault((finding["severity"], finding["title"]), []).append(points)
    total = sum(sum(points) for points in groups.values()) or 1
    severities = list(_POINTS)
    return [
        {
            "severity": severity,
            "title": title,
            "findings": len(points),
            "risk_share": round(100 * sum(points) / total),
        }
        for (severity, title), points in sorted(
            groups.items(),
            key=lambda group: (severities.index(group[0][0]), -sum(group[1]), group[0][1]),
        )
    ]


def score_after_fixes(findings: Iterable[dict], lines: int) -> List[Tuple[str, int, int]]:
    """Return (severity, findings, new score) for fixing one severity after the other."""
    remaining = list(findings)
    steps = []
    for severity in _POINTS:
        kept = [finding for finding in remaining if finding["severity"] != severity]
        if len(kept) < len(remaining):
            steps.append((severity, len(remaining) - len(kept), security_score(kept, lines)))
            remaining = kept
    return steps


def _risk_points(findings: Iterable[dict]) -> List[Tuple[dict, float]]:
    """Return every finding with its points, after reducing repeats of one kind of problem."""
    by_title: Dict[str, List[Tuple[float, dict]]] = {}
    for finding in findings:
        points = _POINTS[finding["severity"]] * _CERTAINTY[finding["confidence"]]
        by_title.setdefault(finding["title"], []).append((points, finding))
    return [
        (finding, points / position)
        for group in by_title.values()
        for position, (points, finding) in enumerate(
            sorted(group, key=lambda item: -item[0]), start=1
        )
    ]
