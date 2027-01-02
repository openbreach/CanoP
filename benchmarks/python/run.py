"""Reproducible smoke benchmarks for CanoP's Python scanner.

``legacy`` and ``v2`` measure one taint engine on its own. ``cli`` runs ``canop scan``
with its default options, so it measures what users see.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[2]
BENCHMARK_DIR = Path(__file__).resolve().parent
CASES_DIR = BENCHMARK_DIR / "cases"
RESULTS_PATH = BENCHMARK_DIR / "SMOKE_RESULTS.md"
ENGINES = ("legacy", "v2", "cli")
CHECKED_ENGINES = ("v2", "cli")
# Where the data goes: one function, several functions in a file, or several files.
SCOPES = ("intra", "inter-function", "inter-file")

sys.path.insert(0, str(ROOT))


@dataclass(frozen=True)
class Case:
    path: Path
    kind: str
    expected_rule: str | None
    expected_line: int | None
    lines: int
    scope: str = "intra"
    helpers: tuple[Path, ...] = ()

    @property
    def expected_miss(self) -> bool:
        """Flows through another file are not followed, so missing them is not an error."""
        return self.scope == "inter-file" and self.expected_line is not None


@dataclass(frozen=True)
class Metrics:
    tp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        total = self.precision + self.recall
        return 2 * self.precision * self.recall / total if total else 0.0


@dataclass(frozen=True)
class EngineRun:
    engine: str
    elapsed_s: float | None
    locations: dict[Path, Counter[tuple[int, str]]]
    elapsed_samples_s: tuple[float, ...] = ()


def load_cases(root: Path = CASES_DIR) -> list[Case]:
    cases = []
    for path in sorted(root.rglob("*.py")):
        lines = path.read_text(encoding="utf-8").splitlines()
        if lines and lines[0] == "# helper":
            continue
        if not lines or not lines[0].startswith("# expect: "):
            raise ValueError(f"{path}: first line must declare an expectation")
        scope = lines[1].removeprefix("# scope: ").strip() if len(lines) > 1 else ""
        if scope not in SCOPES:
            raise ValueError(f"{path}: second line must be '# scope: ' and one of {SCOPES}")
        helpers = tuple(
            sorted(other.resolve() for other in path.parent.glob("*.py") if other != path)
            if scope == "inter-file"
            else ()
        )
        annotation = lines[0][len("# expect: ") :].strip()
        if annotation == "none":
            expected_rule, expected_line = None, None
        else:
            try:
                expected_rule, line_text = annotation.rsplit("@", 1)
                expected_line = int(line_text)
            except (ValueError, TypeError) as exc:
                raise ValueError(
                    f"{path}: expectation must be '<rule_id>@<line>' or 'none'"
                ) from exc
            if not expected_rule or expected_line < 1 or expected_line > len(lines):
                raise ValueError(f"{path}: invalid expected rule or line")
        cases.append(
            Case(
                path=path.resolve(),
                kind=path.relative_to(root).parts[0],
                expected_rule=expected_rule,
                expected_line=expected_line,
                lines=len(lines),
                scope=scope,
                helpers=helpers,
            )
        )
    if not cases:
        raise ValueError(f"no Python benchmark cases found under {CASES_DIR}")
    return cases


def _locations_from_findings(
    findings: Iterable[dict], cases: list[Case], base_root: Path = ROOT
) -> dict[Path, Counter[tuple[int, str]]]:
    case_paths = {path: case.path for case in cases for path in (case.path, *case.helpers)}
    locations: dict[Path, Counter[tuple[int, str]]] = defaultdict(Counter)
    for finding in findings:
        candidate = Path(finding["path"])
        if not candidate.is_absolute():
            candidate = base_root / candidate
        candidate = candidate.resolve()
        if candidate in case_paths:
            case_path = case_paths[candidate]
            # Nothing is expected in a helper file, so line 0 never matches.
            line = int(finding["line"]) if candidate == case_path else 0
            locations[case_path][(line, finding["rule_id"])] += 1
    return locations


def _run_engine(engine: str, cases: list[Case], scan_root: Path) -> EngineRun:
    with tempfile.TemporaryDirectory(prefix="canop-benchmark-") as directory:
        return _run_command(engine, cases, scan_root, Path(directory) / "results.json")


def _run_command(engine: str, cases: list[Case], scan_root: Path, output: Path) -> EngineRun:
    code = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "root = Path(sys.argv[1])\n"
        "if sys.argv[2] == 'legacy':\n"
        "    from canop.python_taint import PythonTaintAnalyzer\n"
        "    findings = PythonTaintAnalyzer().analyze_files(root)\n"
        "else:\n"
        "    from canop.taint.engine import TaintEngine\n"
        "    findings = TaintEngine().analyze_files(root)\n"
        "Path(sys.argv[3]).write_text(json.dumps({'findings': findings}))\n"
    )
    if engine == "cli":
        command = ["-m", "canop.cli", "scan", str(scan_root), "--json-out", str(output)]
    else:
        command = ["-c", code, str(scan_root), engine, str(output)]
    env = os.environ.copy()
    env.pop("CANOP_TAINT_ENGINE", None)
    existing_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        str(ROOT) if not existing_pythonpath else str(ROOT) + os.pathsep + existing_pythonpath
    )
    started = time.perf_counter()
    result = subprocess.run(
        [sys.executable, *command],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        env=env,
    )
    elapsed = time.perf_counter() - started
    if result.returncode != 0:
        raise RuntimeError(f"{engine} exited {result.returncode}: {result.stderr.strip()}")
    try:
        findings = json.loads(output.read_text(encoding="utf-8"))["findings"]
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{engine} wrote no results: {result.stdout[-2000:]}") from exc
    return EngineRun(
        engine=engine,
        elapsed_s=elapsed,
        locations=_locations_from_findings(findings, cases, scan_root),
    )


def measure_case(case: Case, run: EngineRun) -> Metrics:
    counts = run.locations.get(case.path, Counter())
    tp = fn = 0
    if case.expected_line is not None:
        tp = min(counts[(case.expected_line, case.expected_rule)], 1)
        fn = 1 - tp
    return Metrics(tp, sum(counts.values()) - tp, fn)


def measure(cases: list[Case], run: EngineRun) -> dict[str, Metrics]:
    """Measure each kind, leaving out expected misses but not their false positives."""
    by_kind: dict[str, list[Metrics]] = defaultdict(list)
    for case in cases:
        item = measure_case(case, run)
        by_kind[case.kind].append(Metrics(0, item.fp, 0) if case.expected_miss else item)
    return {kind: _overall(by_kind[kind]) for kind in sorted(by_kind)}


def measure_scopes(cases: list[Case], run: EngineRun) -> dict[str, Metrics]:
    """Measure each scope, counting every miss."""
    return {
        scope: _overall([measure_case(case, run) for case in cases if case.scope == scope])
        for scope in SCOPES
        if any(case.scope == scope for case in cases)
    }


def repeated_cases(cases: list[Case]) -> list[Path]:
    """Return cases whose code another case already contains."""
    seen = set()
    repeated = []
    for case in cases:
        code = tuple(
            path.read_text(encoding="utf-8").split("\n", 2)[-1]
            for path in (case.path, *case.helpers)
        )
        if code in seen:
            repeated.append(case.path)
        seen.add(code)
    return repeated


def _overall(metrics: Iterable[Metrics]) -> Metrics:
    items = list(metrics)
    return Metrics(
        sum(item.tp for item in items),
        sum(item.fp for item in items),
        sum(item.fn for item in items),
    )


def run_scale_benchmark(engine: str, cases: list[Case]) -> EngineRun:
    with tempfile.TemporaryDirectory(prefix="canop-taint-10k-") as directory:
        root = Path(directory)
        lines = []
        for index in range(100):
            lines.append(f"def function_{index:03d}(value):")
            lines.extend("    value = value + 'x'" for _ in range(98))
            lines.append("    return value")
        source = "\n".join(lines) + "\n"
        if len(source.splitlines()) != 10_000:
            raise RuntimeError("10K LOC fixture must contain exactly 10,000 lines")
        (root / "scale.py").write_text(source, encoding="utf-8")
        runs = [_run_engine(engine, cases, root) for _ in range(3)]
        samples = tuple(run.elapsed_s for run in runs if run.elapsed_s is not None)
        return EngineRun(
            engine=engine,
            elapsed_s=statistics.median(samples),
            locations={},
            elapsed_samples_s=samples,
        )


def git_revision() -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode != 0:
        return "unknown"
    status = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    revision = result.stdout.strip()
    if status.returncode == 0 and status.stdout.strip():
        return f"{revision} (working tree dirty)"
    return revision


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def render_results(cases: list[Case], runs: list[EngineRun], scale_runs: list[EngineRun]) -> str:
    loc = sum(case.lines for case in cases)
    safe = [case for case in cases if case.expected_line is None]
    vulnerable = [case for case in cases if case.expected_line is not None]
    safe_cases, vulnerable_cases = len(safe), len(vulnerable)
    v2_scale = next((run for run in scale_runs if run.engine == "v2"), None)
    if v2_scale is None or v2_scale.elapsed_s is None:
        scale_gate = "not measured"
    else:
        scale_gate = (
            f"pass ({v2_scale.elapsed_s:.3f}s)"
            if v2_scale.elapsed_s < 5.0
            else f"fail ({v2_scale.elapsed_s:.3f}s)"
        )
    result = [
        "# Python taint benchmark results",
        "",
        f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"- Repository revision: `{git_revision()}`",
        f"- Python: `{sys.version.split()[0]}`",
        f"- Platform: `{platform.system()} {platform.release()} ({platform.machine()})`",
        f"- Corpus: {len(cases)} labeled cases ({vulnerable_cases} vulnerable, "
        f"{safe_cases} safe; {safe_cases / len(cases):.1%} safe), {loc:,} LOC",
        "- Hand-written regression corpus; not a real-world app benchmark.",
        "",
        "`legacy` and `v2` are single taint engines. `cli` is `canop scan` with default "
        "options, including the other checks: what users see.",
        "",
        "## By scope",
        "",
        "How far the data travels: inside one function, between functions in one file, or "
        "between files. Flows between files are not followed, so those misses are expected.",
        "",
        "| Engine | Scope | Found | Missed | False positives |",
        "| --- | --- | ---: | ---: | ---: |",
        *(
            f"| {run.engine} | {scope} | {item.tp} | "
            f"{item.fn}{' (expected)' if scope == 'inter-file' and item.fn else ''} | {item.fp} |"
            for run in runs
            for scope, item in measure_scopes(cases, run).items()
        ),
        "",
        "## Overall and per-kind metrics",
        "",
        "Expected misses are left out here.",
        "",
        "| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for run in runs:
        by_kind = measure(cases, run)
        total = _overall(by_kind.values())
        for kind, metrics in [("overall", total), *by_kind.items()]:
            result.append(
                f"| {run.engine} | {kind} | {metrics.tp} | {metrics.fp} | "
                f"{metrics.fn} | {_pct(metrics.precision)} | "
                f"{_pct(metrics.recall)} | {_pct(metrics.f1)} | "
                f"{run.elapsed_s:.3f}s |"
            )
    result.extend(
        [
            "",
            "## Synthetic 10K LOC scan",
            "",
            "Each engine scans a deterministic, generated 10,000-line Python file "
            "containing 100 independent functions. Times are the median of three "
            "runs; the reported range shows all three measurements. This is a "
            "repeatable throughput check, not a representative substitute for a "
            "real application.",
            "",
            "| Engine | Median wall time (3 runs) | Wall-time range |",
            "| --- | ---: | ---: |",
        ]
    )
    for scale_run in scale_runs:
        if scale_run.elapsed_s is not None:
            elapsed = f"{scale_run.elapsed_s:.3f}s"
            bounds = (
                f"{min(scale_run.elapsed_samples_s):.3f}-{max(scale_run.elapsed_samples_s):.3f}s"
            )
        else:
            elapsed, bounds = "not measured", "—"
        result.append(f"| {scale_run.engine} | {elapsed} | {bounds} |")
    result.extend(
        [
            "",
            f"- Synthetic 10K LOC limit (<5s): **{scale_gate}**.",
        ]
    )
    result.extend(
        [
            "",
            "## Limits of this benchmark",
            "",
            f"- Labeled-corpus thresholds (>=150 different cases, >=40% safe): "
            f"**{'pass' if len(cases) >= 150 and safe_cases / len(cases) >= 0.4 else 'not met'}** "
            f"({len(cases)} cases; {safe_cases / len(cases):.1%} safe).",
            "",
            "This is a hand-written regression corpus; its results apply only to "
            "these cases and the synthetic throughput input, not to real "
            "applications. See REAL_PROJECTS.md for false positives on real projects. "
            "How many real vulnerabilities are missed has not been measured.",
            "",
            "No random inputs are used. The case annotations and tool configuration "
            "are version-controlled alongside this report.",
            "",
        ]
    )
    return "\n".join(result)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--engines",
        default=",".join(ENGINES),
        help=f"comma-separated CanoP engines ({', '.join(ENGINES)})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=RESULTS_PATH,
        help="Markdown report destination (default: benchmarks/python/SMOKE_RESULTS.md)",
    )
    parser.add_argument(
        "--check-v2",
        action="store_true",
        help="enforce case labels for v2 and cli, and the 5s median 10K LOC limit for v2",
    )
    args = parser.parse_args()
    selected = [value.strip() for value in args.engines.split(",") if value.strip()]
    if not selected or len(set(selected)) != len(selected):
        parser.error("--engines must list at least one unique engine")
    unknown = sorted(set(selected) - set(ENGINES))
    if unknown:
        parser.error(f"unknown engine(s): {', '.join(unknown)}")
    if args.check_v2 and not set(CHECKED_ENGINES) <= set(selected):
        parser.error("--check-v2 requires v2 and cli in --engines")

    try:
        cases = load_cases()
        if args.check_v2:
            repeated = repeated_cases(cases)
            if repeated:
                raise ValueError(f"Cases repeat others: {', '.join(map(str, repeated))}")
            if len(cases) < 150:
                raise ValueError(
                    f"Benchmark requires at least 150 labeled cases; found {len(cases)}"
                )
            safe_cases = sum(case.expected_line is None for case in cases)
            if safe_cases / len(cases) < 0.4:
                raise ValueError(
                    f"Benchmark requires at least 40% safe cases; found {safe_cases}/{len(cases)}"
                )
        runs = [_run_engine(engine, cases, CASES_DIR) for engine in selected]
        scale_runs = [run_scale_benchmark(engine, cases) for engine in selected]
        for run in runs:
            print(f"{run.engine}: {len(run.locations)} files with findings, {run.elapsed_s:.3f}s")
        for scale_run in scale_runs:
            if scale_run.elapsed_s is not None:
                print(f"{scale_run.engine} 10K LOC scan: {scale_run.elapsed_s:.3f}s")
        report = render_results(cases, runs, scale_runs)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report, encoding="utf-8")
        print(f"Results written to {args.output}")
        if args.check_v2:
            failures = [
                f"{run.engine} {kind}: TP={value.tp}, FP={value.fp}, FN={value.fn}"
                for run in runs
                if run.engine in CHECKED_ENGINES
                for kind, value in measure(cases, run).items()
                if value.fp or value.fn
            ]
            if failures:
                raise RuntimeError("smoke cases failed: " + "; ".join(failures))
            v2_scale = next(run for run in scale_runs if run.engine == "v2")
            if v2_scale.elapsed_s is None or v2_scale.elapsed_s >= 5.0:
                raise RuntimeError(
                    f"v2 10K LOC median must be below 5 seconds; measured {v2_scale.elapsed_s!r}"
                )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"benchmark failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
