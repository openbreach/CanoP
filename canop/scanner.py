"""
CanoP Static Analysis Scanner
------------------------------
Finds the Python files of a project, runs the analyzers on them, and scores the result.
The findings are plain dicts that can be exported as JSON or SARIF.
"""

import logging
import os
import subprocess
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Callable, Dict, Iterable, List, Optional, Set

from canop import __version__
from canop.config import load_config
from canop.dedupe import merge_findings
from canop.files import find_files, scan_root
from canop.ignore import drop_ignored, is_test_file
from canop.python_taint import PythonTaintAnalyzer
from canop.taint.engine import TaintEngine, read_source

logger = logging.getLogger("canop.scanner")

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")  # From worst to least.
CONFIDENCES = ("LOW", "MEDIUM", "HIGH")
_SEVERITY_WEIGHTS = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}
_ENGINE_LABELS = {"legacy": "taint", "v2": "taint-v2", "both": "taint+taint-v2"}


def _git(root: Path, *arguments: str) -> Set[str]:
    """Run a Git command that prints file names relative to ``root``."""
    # A scanned repository must not be able to start programs through its own settings.
    command = ["git", "-c", "core.fsmonitor=false", *arguments, "-z"]
    output = subprocess.run(command, cwd=root, capture_output=True, check=True).stdout
    return {os.fsdecode(name) for name in output.split(b"\0") if name}


def _get_changed_files(root: Path) -> Set[str]:
    """Return files below ``root`` that differ from the last commit, or are not in Git."""
    try:
        new = _git(root, "ls-files", "--others", "--exclude-standard")
        try:
            return new | _git(root, "diff", "--name-only", "--relative", "--no-ext-diff", "HEAD")
        except subprocess.CalledProcessError:
            # Nothing was committed yet, so every file is new.
            return new | _git(root, "ls-files", "--cached")
    except FileNotFoundError as exc:
        raise RuntimeError("--changed needs Git, which is not installed") from exc
    except subprocess.CalledProcessError as exc:
        reason = exc.stderr.decode(errors="replace").strip().splitlines()
        detail = f" ({reason[0]})" if reason else ""
        raise RuntimeError(f"--changed only works in a Git repository{detail}") from exc


def _count_severities(findings: Iterable[dict]) -> Dict[str, int]:
    counts = Counter(finding["severity"] for finding in findings)
    return {severity: counts[severity] for severity in SEVERITIES}


def calculate_security_score(findings: List[dict]) -> dict:
    """
    Calculate a security score (0-100) and letter grade (A+ to F).

    Formula:
      penalty = sum(severity_weight * count)
      score = max(0, 100 - penalty)

    Weights: CRITICAL=25, HIGH=10, MEDIUM=4, LOW=1, INFO=0

    Grades:
      A+ = 100, A = 90-99, B = 80-89, C = 65-79, D = 50-64, F = 0-49

    If any CRITICAL exists, score is capped at 49 (F).
    """
    counts = _count_severities(findings)
    score = max(0, 100 - sum(_SEVERITY_WEIGHTS[name] * count for name, count in counts.items()))
    if counts["CRITICAL"]:
        score = min(score, 49)
    limits = ((100, "A+"), (90, "A"), (80, "B"), (65, "C"), (50, "D"), (0, "F"))
    return {"score": score, "grade": next(grade for lowest, grade in limits if score >= lowest)}


def _drop_accepted(findings: List[dict], root: Path) -> List[dict]:
    """Apply ``# canop: ignore`` comments."""
    by_path: Dict[str, List[dict]] = {}
    for finding in findings:
        by_path.setdefault(finding["path"], []).append(finding)
    return [
        finding
        for path, found in by_path.items()
        for finding in drop_ignored(found, read_source(root / path).split("\n"))
    ]


def run_scan(
    path: str,
    changed_only: bool = False,
    on_file: Optional[Callable[[str], None]] = None,
    taint_mode: str = "balanced",
    taint_engine: str = "v2",
    parallel: bool = False,
    min_confidence: str = "LOW",
) -> dict:
    """
    Scan a folder or a single Python file for security vulnerabilities.

    Every scan checks for secrets, weak cryptography, and insecure settings. Taint
    analysis also runs unless ``taint_mode`` is "fast". Files that match ``.canopignore``
    or the ``ignore`` setting of ``.canop.yml`` are left out.

    Returns a dict with the findings, their counts, and ``security_score`` and
    ``security_grade``, which are None if no file could be analyzed.

    Args:
        path: Folder or file to scan.
        changed_only: If True, only scan files changed in git.
        on_file: Optional callback(file_path) called for each file scanned (for progress).
        taint_mode: fast, balanced, or deep.
        taint_engine: Python taint engine: legacy, v2, or both.
        parallel: Analyze large projects in several processes. Only use this from a
            program's main module, because workers import it again.
        min_confidence: Leave out findings below this confidence: LOW, MEDIUM, or HIGH.
    """
    if taint_mode not in {"fast", "balanced", "deep"}:
        raise ValueError("taint_mode must be fast, balanced, or deep")
    if taint_engine not in _ENGINE_LABELS:
        raise ValueError("taint_engine must be legacy, v2, or both")
    if min_confidence not in CONFIDENCES:
        raise ValueError("min_confidence must be LOW, MEDIUM, or HIGH")

    started = perf_counter()
    root, file = scan_root(Path(path))
    changed = _get_changed_files(root) if changed_only else None
    files = find_files(root, only=changed, ignore=load_config(root).ignore, file=file)

    # The checks run with every engine, and when taint analysis is off.
    analyzer = TaintEngine(
        "fast" if taint_engine == "legacy" else taint_mode, parallel=parallel, checks=True
    )
    found = analyzer.find(files, on_file)
    if taint_mode != "fast" and taint_engine != "v2":
        found += PythonTaintAnalyzer().find(files)
    # Comments are applied last, so that they work for every engine.
    found = _drop_accepted(merge_findings(found), root)

    for finding in found:
        if is_test_file(finding["path"]):
            finding["confidence"] = "LOW"
    lowest = CONFIDENCES.index(min_confidence)
    findings = [item for item in found if CONFIDENCES.index(item["confidence"]) >= lowest]
    hidden = [item for item in found if CONFIDENCES.index(item["confidence"]) < lowest]
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["path"], f["line"]))

    skipped = {**files.skipped, **analyzer.skipped_files}
    analyzed = [name for name in files.paths if name not in skipped]
    score = calculate_security_score(findings) if analyzed else {"score": None, "grade": None}

    return {
        "scan_id": uuid.uuid4().hex[:12],
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "path": str(root if file is None else root / file),
        "files_scanned": len(analyzed),
        "lines_scanned": sum(len(read_source(root / name).splitlines()) for name in analyzed),
        "duration_ms": int((perf_counter() - started) * 1000),
        "severity_counts": _count_severities(findings),
        "findings": findings,
        "security_score": score["score"],
        "security_grade": score["grade"],
        "changed_only": changed_only,
        "files_skipped_ignore": files.ignored,
        "files_not_analyzed": [
            {"path": name, "reason": reason} for name, reason in sorted(skipped.items())
        ],
        "engine": "checks" if taint_mode == "fast" else _ENGINE_LABELS[taint_engine],
        "language_breakdown": {"python": len(findings)} if findings else {},
        "framework_handler_count": analyzer.framework_handler_count,
        "min_confidence": min_confidence,
        "hidden_findings": len(hidden),
        "hidden_severity_counts": _count_severities(hidden),
    }


def _sarif_flow(finding: dict) -> dict:
    """Describe a finding's trace as the steps of a SARIF code flow."""
    locations = []
    for step in finding["trace"]:
        location: dict = {"message": {"text": step["description"]}}
        if step["line"] > 0:
            region = {"startLine": step["line"]}
            if step.get("col", 0) > 0:
                region["startColumn"] = step["col"]
            location["physicalLocation"] = {
                "artifactLocation": {"uri": finding["path"]},
                "region": region,
            }
        locations.append({"location": location})
    return {"threadFlows": [{"locations": locations}]}


def export_sarif(scan_result: dict) -> dict:
    """Convert scan results to SARIF v2.1.0 format for CI/CD integration."""
    levels = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}
    rules = {}
    results = []

    for f in scan_result["findings"]:
        rid = f["rule_id"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "shortDescription": {"text": f["message"]},
                "properties": {"severity": f["severity"]},
            }
            if f.get("cwe"):
                rules[rid]["relationships"] = [
                    {
                        "target": {"id": f["cwe"], "toolComponent": {"name": "CWE"}},
                        "kinds": ["superset"],
                    }
                ]

        result = {
            "ruleId": rid,
            "level": levels.get(f["severity"], "note"),
            "message": {"text": f["message"]},
            "properties": {
                "confidence": f["confidence"],
                "engine": f["engine"],
                "source": f["source"],
                "sink": f["sink"],
                "trace": f["trace"],
                "taintMode": f["taint_mode"],
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["path"]},
                        "region": {"startLine": f["line"], "startColumn": f["col"]},
                    }
                }
            ],
        }
        if f["trace"]:
            result["codeFlows"] = [_sarif_flow(f)]
        results.append(result)

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CanoP",
                        "version": __version__,
                        "informationUri": "https://github.com/openbreach/CanoP",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
