"""Merge findings so that each problem is reported once."""

from typing import Dict, List, Set, Tuple

# Lower is better. Taint findings explain how the data gets there.
_ENGINE_ORDER = {"taint-v2": 0, "taint": 1}


def merge_findings(findings: List[dict]) -> List[dict]:
    """Drop repeats, and findings that a better engine already explains on the same line."""
    kept: List[dict] = []
    exact: Set[Tuple[str, str, int]] = set()
    explained: Dict[Tuple[str, int, str], int] = {}
    for finding in sorted(findings, key=_order):
        path, line, order = finding["path"].replace("\\", "/"), finding["line"], _order(finding)
        if (path, finding["rule_id"], line) in exact:
            continue
        if explained.get((path, line, finding["cwe"]), order) < order:
            continue
        exact.add((path, finding["rule_id"], line))
        for place in {line, (finding["sink"] or finding)["line"]}:
            explained.setdefault((path, place, finding["cwe"]), order)
        kept.append(finding)
    return sorted(kept, key=lambda item: (item["path"], item["line"], item["col"], item["rule_id"]))


def _order(finding: dict) -> int:
    return _ENGINE_ORDER.get(finding["engine"], len(_ENGINE_ORDER))
