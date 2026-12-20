"""File-level integration for the v2 Python taint engine."""

import ast
import logging
import time
from pathlib import Path
from typing import List, Optional, Set

from .cfg import CFGBuilder, Edge
from .guards import refine_edge
from .python_models import ImportMap, detect_framework_handler, init_handler_env
from .solver import AnalysisBudgetExceeded, Solver
from .specs import TaintSpecs
from .summaries import build_function_summaries
from .trace import TraceStep, build_trace
from .transfer import RawFinding, TransferContext, _node_name, collect_findings, transfer_node

logger = logging.getLogger("canop.taint.engine")
_MAX_ANALYSIS_SECONDS = 2.0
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
_CATEGORY_BY_KIND = {
    "code": "code-injection",
    "cmd": "command-injection",
    "sql": "sql-injection",
    "path": "path-traversal",
    "ssrf": "ssrf",
    "xss": "xss",
    "deser": "deserialization",
    "redirect": "open-redirect",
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
}


class TaintEngine:
    def __init__(self, taint_mode: str = "balanced") -> None:
        if taint_mode not in {"fast", "balanced", "deep"}:
            raise ValueError(
                "unsupported taint mode "
                f"{taint_mode!r}; expected fast, balanced, or deep"
            )
        self.taint_mode = taint_mode
        self.framework_handler_count = 0
        self.specs = (
            None
            if taint_mode == "fast"
            else TaintSpecs.load(
                Path(__file__).parents[1] / "rules",
                mode=taint_mode,
            )
        )

    def analyze_files(
        self, root: Path, changed_files: Optional[Set[str]] = None
    ) -> List[dict]:
        if self.taint_mode == "fast":
            return []

        self.framework_handler_count = 0
        root = Path(root).resolve()
        from canop.scanner import _is_ignored, _load_ignore_patterns

        ignore_patterns = _load_ignore_patterns(root)
        changed = (
            None
            if changed_files is None
            else {self._normalize_path(path) for path in changed_files}
        )
        findings: List[dict] = []

        for path in sorted(root.rglob("*.py")):
            if any(part in _IGNORED_DIRS for part in path.relative_to(root).parts):
                continue
            rel_path = path.relative_to(root).as_posix()
            if changed is not None and self._normalize_path(rel_path) not in changed:
                continue
            if ignore_patterns and _is_ignored(rel_path, ignore_patterns):
                continue

            try:
                source = path.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=str(path))
            except Exception as exc:
                line = getattr(exc, "lineno", None)
                suffix = f":{line}" if line else ""
                logger.warning("analysis_skipped %s%s: %s", rel_path, suffix, exc)
                continue

            lines = source.splitlines()
            import_map = ImportMap.build(tree)
            assert self.specs is not None
            summaries = build_function_summaries(
                tree,
                self.specs,
                import_map=import_map,
                taint_mode=self.taint_mode,
            )
            functions = sorted(
                (
                    node
                    for node in ast.walk(tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                ),
                key=lambda node: (
                    getattr(node, "lineno", 0),
                    getattr(node, "col_offset", 0),
                    node.name,
                ),
            )
            for function in functions:
                findings.extend(
                    self._analyze_scope(
                        function,
                        tree,
                        import_map,
                        rel_path,
                        lines,
                        getattr(function, "lineno", 1),
                        summaries.resolver_for(
                            summaries.qualname_for(function)
                        ),
                        summaries.base_context,
                    )
                )

            module_statements = [
                node
                for node in tree.body
                if not isinstance(
                    node,
                    (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
                )
            ]
            findings.extend(
                self._analyze_scope(
                    module_statements,
                    tree,
                    import_map,
                    rel_path,
                    lines,
                    1,
                    summaries.resolver_for(""),
                    summaries.base_context,
                )
            )

        return sorted(
            findings,
            key=lambda finding: (
                finding["path"],
                finding["line"],
                finding["col"],
                finding["rule_id"],
            ),
        )

    def _analyze_scope(
        self,
        scope,
        module: ast.Module,
        import_map: ImportMap,
        rel_path: str,
        lines: List[str],
        scope_line: int,
        summary_resolver=None,
        base_context: Optional[TransferContext] = None,
    ) -> List[dict]:
        try:
            started = time.monotonic()
            context = TransferContext.from_module(
                module,
                scope if isinstance(scope, ast.AST) else None,
                self.specs,
                import_map=import_map,
                taint_mode=self.taint_mode,
                base_context=base_context,
            )
            context.summary_resolver = summary_resolver
            cfg = CFGBuilder().build(scope)
            init_env = {}
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                init_env = init_handler_env(scope, module)
                _, _, detected = detect_framework_handler(scope, module)
                if detected:
                    self.framework_handler_count += 1
            remaining = _MAX_ANALYSIS_SECONDS - (time.monotonic() - started)
            if remaining <= 0:
                raise AnalysisBudgetExceeded(
                    f"analysis exceeded the {_MAX_ANALYSIS_SECONDS:g}-second limit"
                )
            entry_envs = Solver(
                cfg,
                lambda node, env: transfer_node(node, env, context),
                refine_edge=lambda edge, env: (
                    refine_edge(edge, env, context)
                    if isinstance(edge, Edge)
                    else env
                ),
                init_env=init_env,
                deadline_s=remaining,
            ).solve()
            findings = [
                self._finding(finding, context, rel_path, lines)
                for finding in collect_findings(cfg, entry_envs, context)
            ]
            if time.monotonic() - started > _MAX_ANALYSIS_SECONDS:
                raise AnalysisBudgetExceeded(
                    f"analysis exceeded the {_MAX_ANALYSIS_SECONDS:g}-second limit"
                )
            return findings
        except Exception as exc:
            logger.warning(
                "analysis_skipped %s:%d: %s",
                rel_path,
                scope_line,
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
                tuple(
                    (hop.line, hop.col, hop.var, hop.note)
                    for hop in hit.trace
                ),
                hit.label,
                hit.origin.line,
                hit.origin.col,
            ),
        )
        line = getattr(finding.node, "lineno", 1)
        col = getattr(finding.node, "col_offset", 0) + 1
        dotted = _node_name(finding.node.func) or finding.spec.name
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
        if any(
            hit.unknown_guard
            or any(hop.note.startswith("checked by ") for hop in hit.trace)
            for hit in finding.hits
        ):
            confidence = {"HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}[
                confidence
            ]
        trace = build_trace(
            item,
            {
                "kind": finding.spec.kind,
                "name": sink_name,
                "line": (
                    finding.trace_sink_line
                    if finding.trace_sink_line is not None
                    else line
                ),
                "col": (
                    finding.trace_sink_col + 1
                    if finding.trace_sink_col is not None
                    else col
                ),
            },
            lines,
        )
        serialized_trace = [
            self._trace_step(step, lines) for step in trace.steps
        ]
        label_count = len({hit.label for hit in finding.hits})
        message = (
            f"Attacker-controlled data reaches a dangerous "
            f"{finding.spec.kind} sink."
        )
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
                "line": (
                    finding.trace_sink_line
                    if finding.trace_sink_line is not None
                    else line
                ),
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
