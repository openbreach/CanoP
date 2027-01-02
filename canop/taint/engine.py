"""File-level integration for the v2 Python taint engine."""

import ast
import logging
import os
import time
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ..checks import run_checks
from ..dedupe import merge_findings
from ..ignore import _has_ignore_comment, _is_ignored, _load_ignore_patterns
from .cfg import CFGBuilder, Edge
from .external import NoSummaries, ProjectFile, ProjectModules, SummaryProvider
from .guards import refine_edge
from .lattice import SQL_VALUE, Item, Origin
from .python_models import ImportMap, detect_framework_handler, is_flask_view
from .solver import AnalysisBudgetExceeded, Solver
from .specs import TaintSpecs
from .summaries import Scope, SummaryIndex, build_function_summaries
from .trace import TraceStep, build_trace
from .transfer import RawFinding, TransferContext, _chained_name, collect_findings, transfer_node

logger = logging.getLogger("canop.taint.engine")
_MAX_ANALYSIS_SECONDS = 2.0
_MAX_JOBS = 4
_WEB_FRAMEWORKS = {
    "aiohttp",
    "bottle",
    "django",
    "falcon",
    "fastapi",
    "flask",
    "ninja",
    "pyramid",
    "quart",
    "rest_framework",
    "sanic",
    "starlette",
    "tornado",
    "werkzeug",
}
# Starting worker processes costs more than it saves below this much source code.
_PARALLEL_BYTES = 400_000
_IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
}
_LEGACY_RULE_IDS = {
    "eval": "CANOP-TAINT-CODE-INJECTION",
    "exec": "CANOP-TAINT-CODE-INJECTION",
    "os.system": "CANOP-TAINT-COMMAND-INJECTION",
    "os.popen": "CANOP-TAINT-COMMAND-INJECTION",
    "subprocess.run": "CANOP-TAINT-COMMAND-INJECTION",
    "subprocess.call": "CANOP-TAINT-COMMAND-INJECTION",
    "subprocess.check_call": "CANOP-TAINT-COMMAND-INJECTION",
    "subprocess.check_output": "CANOP-TAINT-COMMAND-INJECTION",
    "subprocess.Popen": "CANOP-TAINT-COMMAND-INJECTION",
    "cursor.execute": "CANOP-TAINT-SQL-INJECTION",
    "connection.execute": "CANOP-TAINT-SQL-INJECTION",
}
_TEXT_ANNOTATIONS = {"Any", "AnyStr", "str"}
_PATH_PROBES = {
    "py.os.path.exists",
    "py.os.path.isfile",
    "py.os.path.isdir",
    "py.pathlib.exists",
    "py.pathlib.is_file",
    "py.pathlib.is_dir",
}
_CATEGORY_BY_KIND = {
    "code": "code-injection",
    "cmd": "command-injection",
    "sql": "sql-injection",
    "path": "path-traversal",
    "ssrf": "ssrf",
    "xss": "xss",
    "deser": "deserialization",
    "redirect": "open-redirect",
    "ldap": "ldap-injection",
    "template": "template-injection",
    "xpath": "xpath-injection",
}
_FIX_HINT_BY_KIND = {
    "code": "Avoid dynamic code execution; use structured parsing or dispatch.",
    "cmd": "Pass command arguments as a list and keep shell=False.",
    "sql": "Use parameter placeholders and pass values separately.",
    "path": "Validate paths against an expected base directory.",
    "ssrf": "Allowlist destinations and reject unsafe URL schemes or hosts.",
    "xss": "Use context-aware output encoding or safe template APIs.",
    "deser": "Use a safe serialization format for untrusted data.",
    "redirect": "Allowlist redirect destinations.",
    "ldap": "Escape values with escape_filter_chars before building the filter.",
    "template": "Keep templates fixed and pass values as template variables.",
    "xpath": "Pass values as XPath variables instead of building the query.",
}


def _without_repeats(findings: List[dict]) -> List[dict]:
    """Drop call-site findings already reported at the sink for the same source."""
    direct = {
        (item["rule_id"], item["line"], item["source"]["line"])
        for item in findings
        if item["sink"]["line"] == item["line"]
    }
    # Checking whether a path exists adds nothing once its use is reported.
    used_paths = {
        item["source"]["line"]
        for item in findings
        if item["cwe"] == "CWE-22" and item["rule_id"] not in _PATH_PROBES
    }
    return [
        item
        for item in findings
        if (
            item["sink"]["line"] == item["line"]
            or (item["rule_id"], item["sink"]["line"], item["source"]["line"]) not in direct
        )
        and not (item["rule_id"] in _PATH_PROBES and item["source"]["line"] in used_paths)
    ]


def _may_be_text(annotation: Optional[ast.expr]) -> bool:
    """Return whether a parameter can hold text, given its annotation."""
    if annotation is None:
        return True
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        return any(name in annotation.value for name in _TEXT_ANNOTATIONS)
    return any(
        (isinstance(node, ast.Name) and node.id in _TEXT_ANNOTATIONS)
        or (isinstance(node, ast.Attribute) and node.attr in _TEXT_ANNOTATIONS)
        for node in ast.walk(annotation)
    )


def _is_suppressed(finding: dict, lines: List[str]) -> bool:
    places = {finding["line"], (finding["sink"] or finding)["line"]}
    return any(
        _has_ignore_comment(lines[line - 1], finding["rule_id"])
        for line in places
        if 0 < line <= len(lines)
    )


class _MessageCollector(logging.Handler):
    """Keep a worker's warnings so the main process can log them."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.messages: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


_worker: Optional["TaintEngine"] = None
_worker_messages = _MessageCollector()


def _start_worker(
    taint_mode: str, checks: bool, provider: SummaryProvider, modules: Optional[ProjectModules]
) -> None:
    global _worker
    _worker = TaintEngine(taint_mode, checks=checks, provider=provider)
    _worker._modules = modules
    package = logging.getLogger("canop.taint")
    package.addHandler(_worker_messages)
    package.propagate = False


def _run_worker(task: Tuple[Path, str]) -> Tuple[List[dict], int, List[str]]:
    assert _worker is not None
    _worker.framework_handler_count = 0
    _worker_messages.messages = []
    findings = _worker._analyze_file(*task)
    return findings, _worker.framework_handler_count, _worker_messages.messages


class TaintEngine:
    def __init__(
        self,
        taint_mode: str = "balanced",
        parallel: bool = False,
        checks: bool = False,
        provider: Optional[SummaryProvider] = None,
    ) -> None:
        """Create an engine.

        ``checks`` also looks for secrets, weak cryptography, and insecure settings.
        ``provider`` describes functions in other files, which are opaque without one.
        Only use ``parallel`` from a program's main module.
        """
        if taint_mode not in {"fast", "balanced", "deep"}:
            raise ValueError(
                f"unsupported taint mode {taint_mode!r}; expected fast, balanced, or deep"
            )
        self.taint_mode = taint_mode
        self.parallel = parallel
        self.checks = checks
        self.provider = provider or NoSummaries()
        self._modules: Optional[ProjectModules] = None
        self.framework_handler_count = 0
        self.specs = (
            None
            if taint_mode == "fast"
            else TaintSpecs.load(
                Path(__file__).parents[1] / "rules",
                mode=taint_mode,
            )
        )

    def analyze_files(self, root: Path, changed_files: Optional[Set[str]] = None) -> List[dict]:
        if self.taint_mode == "fast" and not self.checks:
            return []

        self.framework_handler_count = 0
        root = Path(root).resolve()
        self._modules = ProjectModules(root)
        ignore_patterns = _load_ignore_patterns(root)
        changed = (
            None
            if changed_files is None
            else {self._normalize_path(path) for path in changed_files}
        )
        tasks: List[Tuple[Path, str]] = []

        for path in sorted(root.rglob("*.py")):
            if any(part in _IGNORED_DIRS for part in path.relative_to(root).parts):
                continue
            rel_path = path.relative_to(root).as_posix()
            if changed is not None and self._normalize_path(rel_path) not in changed:
                continue
            if ignore_patterns and _is_ignored(rel_path, ignore_patterns):
                continue
            tasks.append((path, rel_path))

        return sorted(
            self._analyze_tasks(tasks),
            key=lambda finding: (
                finding["path"],
                finding["line"],
                finding["col"],
                finding["rule_id"],
            ),
        )

    def _analyze_tasks(self, tasks: List[Tuple[Path, str]]) -> List[dict]:
        jobs = min(_MAX_JOBS, (os.cpu_count() or 1) // 2, len(tasks)) if self.parallel else 1
        if jobs > 1:
            sizes = {path: path.stat().st_size for path, _ in tasks if path.is_file()}
            if sum(sizes.values()) >= _PARALLEL_BYTES:
                # Start with the largest files so that no worker finishes long after the rest.
                tasks = sorted(tasks, key=lambda task: -sizes.get(task[0], 0))
                return self._analyze_in_processes(tasks, jobs)
        return [finding for task in tasks for finding in self._analyze_file(*task)]

    def _analyze_in_processes(self, tasks: List[Tuple[Path, str]], jobs: int) -> List[dict]:
        findings: List[dict] = []
        # Forking would copy the caller's logging setup and could deadlock on its threads.
        with ProcessPoolExecutor(
            jobs,
            mp_context=get_context("spawn"),
            initializer=_start_worker,
            initargs=(self.taint_mode, self.checks, self.provider, self._modules),
        ) as pool:
            for found, handlers, messages in pool.map(_run_worker, tasks):
                findings.extend(found)
                self.framework_handler_count += handlers
                for message in messages:
                    logger.warning("%s", message)
        return findings

    def _analyze_file(self, path: Path, rel_path: str) -> List[dict]:
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except Exception as exc:
            line = getattr(exc, "lineno", None)
            suffix = f":{line}" if line else ""
            logger.warning("analysis_skipped %s%s: %s", rel_path, suffix, exc)
            return []

        lines = source.splitlines()
        findings = self._taint_findings(tree, rel_path, lines) if self.specs else []
        if self.checks:
            findings = merge_findings(findings + run_checks(source, tree, rel_path, findings))
        return [finding for finding in findings if not _is_suppressed(finding, lines)]

    def _taint_findings(self, tree: ast.Module, rel_path: str, lines: List[str]) -> List[dict]:
        assert self.specs is not None and self._modules is not None
        summaries = build_function_summaries(
            tree,
            self.specs,
            import_map=ImportMap.build(tree),
            taint_mode=self.taint_mode,
            project=ProjectFile(rel_path, self._modules, self.provider),
        )
        findings = [
            finding
            for scope in summaries.scopes()
            for finding in self._analyze_scope(scope, tree, rel_path, lines)
        ]
        reported = {(finding["cwe"], finding["sink"]["line"]) for finding in findings}
        findings.extend(
            finding
            for finding in self._parameter_findings(summaries, rel_path, lines)
            if (finding["cwe"], finding["sink"]["line"]) not in reported
        )
        return _without_repeats(findings)

    def _parameter_findings(
        self, summaries: SummaryIndex, rel_path: str, lines: List[str]
    ) -> List[dict]:
        """Report helpers that are unsafe for any caller who passes untrusted text."""
        context = summaries.base_context
        specs = {spec.id: spec for spec in context.specs.sinks}
        findings: Dict[Tuple[str, int, int], dict] = {}
        for name, function in summaries.functions.items():
            summary = summaries.summaries.get(name)
            if summary is None or summaries.resolver.callers.get(name):
                # Callers in this file show what is really passed.
                continue
            arguments = function.node.args
            annotations = {
                argument.arg: argument.annotation
                for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
            }
            for index, hits in summary.param_to_sink.items():
                parameter = summary.params[index] if index < len(summary.params) else ""
                if not parameter or not _may_be_text(annotations.get(parameter)):
                    continue
                for hit in hits:
                    misplaced = hit.kind == "sql" and SQL_VALUE in hit.neutralized_so_far
                    audited = self.taint_mode == "deep" and hit.kind in {"code", "deser"}
                    if not (misplaced or audited) or any(
                        hop.note.startswith("summary") for hop in hit.path
                    ):
                        continue
                    node = ast.Call(ast.Name(hit.name, ast.Load()), [], [])
                    node.lineno, node.col_offset = hit.line, hit.col
                    origin = Origin("PARAMETER", "param", function.node.lineno, 0)
                    item = Item("PARAMETER", origin, hit.neutralized_so_far, hit.path)
                    raw = RawFinding(
                        hit.rule_id,
                        specs[hit.rule_id],
                        node,
                        (item,),
                        hit.path,
                        trace_sink_name=hit.name,
                    )
                    finding = self._finding(raw, context, rel_path, lines)
                    if misplaced:
                        finding["message"] = (
                            f"Parameter '{parameter}' is inserted into an SQL statement as text."
                        )
                    else:
                        finding["confidence"] = "LOW"
                        finding["message"] = (
                            f"Parameter '{parameter}' reaches a dangerous {hit.kind} sink."
                        )
                    findings.setdefault((hit.rule_id, hit.line, hit.col), finding)
        return list(findings.values())

    def _analyze_scope(
        self,
        scope: Scope,
        module: ast.Module,
        rel_path: str,
        lines: List[str],
    ) -> List[dict]:
        try:
            started = time.process_time()
            context = scope.context
            cfg = CFGBuilder().build(scope.body)
            if isinstance(scope.body, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _, _, detected = detect_framework_handler(scope.body, module)
                if detected:
                    self.framework_handler_count += 1
                context.html_view = is_flask_view(scope.body, context.imports)
            remaining = _MAX_ANALYSIS_SECONDS - (time.process_time() - started)
            if remaining <= 0:
                raise AnalysisBudgetExceeded(
                    f"analysis exceeded the {_MAX_ANALYSIS_SECONDS:g}-second limit"
                )
            entry_envs = Solver(
                cfg,
                lambda node, env: transfer_node(node, env, context),
                refine_edge=lambda edge, env: (
                    refine_edge(edge, env, context) if isinstance(edge, Edge) else env
                ),
                init_env=scope.initial_env,
                deadline_s=remaining,
            ).solve()
            findings = [
                self._finding(finding, context, rel_path, lines)
                for finding in collect_findings(cfg, entry_envs, context)
            ]
            if time.process_time() - started > _MAX_ANALYSIS_SECONDS:
                raise AnalysisBudgetExceeded(
                    f"analysis exceeded the {_MAX_ANALYSIS_SECONDS:g}-second limit"
                )
            return findings
        except Exception as exc:
            logger.warning(
                "analysis_skipped %s:%d: %s",
                rel_path,
                scope.line,
                exc,
            )
            return []

    def _finding(
        self,
        finding: RawFinding,
        context: TransferContext,
        rel_path: str,
        lines: List[str],
    ) -> dict:
        item = min(
            finding.hits,
            key=lambda hit: (
                len(hit.trace),
                tuple((hop.line, hop.col, hop.var, hop.note) for hop in hit.trace),
                hit.label,
                hit.origin.line,
                hit.origin.col,
            ),
        )
        line = getattr(finding.node, "lineno", 1)
        col = getattr(finding.node, "col_offset", 0) + 1
        dotted = _chained_name(finding.node.func) or finding.spec.name
        sink_name = context.resolve(dotted)
        if finding.trace_sink_name is not None:
            sink_name = finding.trace_sink_name
        rule_id = _LEGACY_RULE_IDS.get(sink_name, finding.spec.id)
        source_specs = [
            spec
            for spec in context.specs.sources
            if spec.label == item.label and spec.kind == item.origin.kind
        ]
        confidence_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        confidence = max(
            (spec.confidence for spec in source_specs),
            key=lambda value: confidence_rank[value],
            default="MEDIUM",
        )
        confidence = max(
            confidence, finding.spec.confidence, key=lambda value: confidence_rank[value]
        )
        if any(
            hit.unknown_guard or any(hop.note.startswith("checked by ") for hop in hit.trace)
            for hit in finding.hits
        ):
            confidence = {"HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}[confidence]
        if all(
            any(hop.note == "framework source" for hop in hit.trace) for hit in finding.hits
        ) and not any(name.partition(".")[0] in _WEB_FRAMEWORKS for name in context.imports):
            # A parameter named "request" means little without a web framework.
            confidence = "LOW"
        trace = build_trace(
            item,
            {
                "kind": finding.spec.kind,
                "name": sink_name,
                "line": (finding.trace_sink_line if finding.trace_sink_line is not None else line),
                "col": (finding.trace_sink_col + 1 if finding.trace_sink_col is not None else col),
            },
            lines,
        )
        serialized_trace = [self._trace_step(step, lines) for step in trace.steps]
        label_count = len({hit.label for hit in finding.hits})
        message = f"Attacker-controlled data reaches a dangerous {finding.spec.kind} sink."
        if len(finding.hits) > 1:
            label_word = "label" if label_count == 1 else "labels"
            message += f" ({label_count} taint {label_word}.)"
        if trace.neutralized_but_insufficient:
            message += (
                f" Escaped for {', '.join(trace.neutralized_but_insufficient)}"
                f" but not for {finding.spec.kind}."
            )
        snippet = "\n".join(lines[max(0, line - 2) : min(len(lines), line + 1)])
        return {
            "rule_id": rule_id,
            "path": rel_path,
            "line": line,
            "col": col,
            "severity": finding.spec.severity,
            "confidence": confidence,
            "category": _CATEGORY_BY_KIND[finding.spec.kind],
            "message": message,
            "snippet": snippet,
            "cwe": finding.spec.cwe,
            "fix_hint": _FIX_HINT_BY_KIND[finding.spec.kind],
            "source": {"kind": item.label, "line": item.origin.line},
            "sink": {
                "kind": sink_name,
                "line": (finding.trace_sink_line if finding.trace_sink_line is not None else line),
            },
            "trace": serialized_trace,
            "engine": "taint-v2",
            "taint_mode": self.taint_mode,
        }

    @staticmethod
    def _trace_step(step: TraceStep, lines: List[str]) -> dict:
        descriptions = {
            "source": step.note,
            "sink": step.note,
            "sanitizer": f"Sanitizer: {step.note}",
            "summary": f"Summary: {step.note}",
            "propagation": (
                step.note
                if step.note.startswith("…")
                else f"Propagated via {step.note} to {step.var}"
            ),
        }
        serialized = {
            "kind": step.kind,
            "description": descriptions[step.kind],
            "line": step.line,
            "variable": step.var,
            "col": step.col,
            "note": step.note,
        }
        if step.kind == "source":
            serialized["origin"] = step.var
        elif step.var:
            serialized["name"] = step.var
        if 1 <= step.line <= len(lines):
            serialized["snippet"] = lines[step.line - 1].strip()
        return serialized

    @staticmethod
    def _normalize_path(path: str) -> str:
        return str(path).replace("\\", "/").removeprefix("./")
