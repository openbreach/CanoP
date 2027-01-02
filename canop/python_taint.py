"""
The older Python taint engine, selected with ``--taint-engine legacy``.

It looks at one function at a time and follows assignments, string operations,
containers, and calls. It only reports code, command, and SQL injection, and
neither recognizes sanitizers nor follows data between functions.
"""

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from .files import FileList, find_files
from .taint.engine import parse_source, read_source
from .taint.wording import PROBLEMS, describe_finding, describe_sink, describe_source


@dataclass
class TaintState:
    tainted: bool = False
    origin: Optional[str] = None
    line: int = 0


SOURCE_CALLS = {
    "input": "python.stdin",
    "sys.argv": "python.argv",
    "os.environ": "python.environment",
    "os.getenv": "python.environment",
    "flask.request": "http.request",
    "django.request": "http.request",
}

SOURCE_ATTRIBUTES = (
    "request.args",
    "request.values",
    "request.form",
    "request.data",
    "request.json",
    "request.headers",
    "request.cookies",
    "request.GET",
    "request.POST",
    "request.body",
)

# Rule IDs are the ones the v2 engine uses for the same calls.
SINKS = {
    "eval": ("py.eval", "code"),
    "exec": ("py.exec", "code"),
    "os.system": ("py.system", "cmd"),
    "os.popen": ("py.popen", "cmd"),
    "subprocess.run": ("py.subprocess.run", "cmd"),
    "subprocess.call": ("py.subprocess.call", "cmd"),
    "subprocess.check_call": ("py.subprocess.check_call", "cmd"),
    "subprocess.check_output": ("py.subprocess.check_output", "cmd"),
    "subprocess.Popen": ("py.subprocess.popen", "cmd"),
    "cursor.execute": ("py.sql.execute", "sql"),
    "connection.execute": ("py.sql.execute", "sql"),
}
_SEVERITY_AND_CWE = {
    "code": ("CRITICAL", "CWE-95"),
    "cmd": ("CRITICAL", "CWE-78"),
    "sql": ("HIGH", "CWE-89"),
}


def _dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return None


def _line_snippet(lines: List[str], line: int) -> str:
    start = max(0, line - 2)
    end = min(len(lines), line + 1)
    return "\n".join(lines[start:end])


def _is_shell_true(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant):
            return keyword.value.value is True
    return False


def _sink_name(call: ast.Call) -> Optional[str]:
    name = _dotted_name(call.func)
    if name in SINKS:
        return name
    if name and name.endswith(".execute"):
        return "cursor.execute" if name.endswith("cursor.execute") else "connection.execute"
    return None


def _source_state(node: ast.AST) -> Optional[TaintState]:
    origin = _source_origin(node)
    return TaintState(True, origin, getattr(node, "lineno", 1)) if origin else None


def _source_origin(node: ast.AST) -> Optional[str]:
    name = _dotted_name(node)
    if name:
        if name in SOURCE_CALLS:
            return SOURCE_CALLS[name]
        if name.startswith("request.") or ".request." in name:
            return "http.request"
        if any(name == suffix or name.endswith("." + suffix) for suffix in SOURCE_ATTRIBUTES):
            return "http.request"

    if isinstance(node, ast.Call):
        call_name = _dotted_name(node.func)
        if call_name in {"input", "os.getenv", "sys.argv"}:
            origin = SOURCE_CALLS.get(call_name)
            return origin
        if call_name in {"flask.request", "django.request"}:
            return "http.request"
        if call_name and (
            call_name.startswith("request.")
            or ".request." in call_name
            or call_name.startswith("flask.request.")
            or call_name.startswith("django.request.")
        ):
            return "http.request"

    if isinstance(node, ast.Attribute):
        if _dotted_name(node).startswith("sys.argv"):
            return "python.argv"

    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Name) and node.value.id in {"sys", "argv"}:
            return "python.argv"

    return None


def _merge_state(*states: Optional[TaintState]) -> TaintState:
    return next((state for state in states if state and state.tainted), TaintState())


class PythonTaintAnalyzer:
    def analyze_files(self, root: Path, changed_files: Optional[Set[str]] = None) -> List[dict]:
        """Analyze a folder's Python files, or only the given ones."""
        return self.find(find_files(Path(root), only=changed_files))

    def find(self, files: FileList) -> List[dict]:
        """Analyze the listed files. Ignore comments are left to the caller."""
        findings: List[dict] = []
        for path in files.paths:
            try:
                source = read_source(files.root / path)
                tree = parse_source(source, path)
            except (OSError, SyntaxError, ValueError, RecursionError):
                continue  # Reported by the checks, which read every file too.
            findings.extend(self._analyze_tree(tree, path, source.split("\n")))
        return findings

    def _analyze_tree(self, tree: ast.AST, path: str, lines: List[str]) -> Iterable[dict]:
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            yield from self._analyze_function(node, path, lines)

        # Module-level analysis catches scripts and top-level Flask handlers.
        yield from self._analyze_statements(
            [
                node
                for node in tree.body
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ],
            path,
            lines,
            {},
        )

    def _analyze_function(
        self,
        function: ast.AST,
        path: str,
        lines: List[str],
    ) -> Iterable[dict]:
        env: Dict[str, TaintState] = {}
        for arg in (*function.args.args, *function.args.kwonlyargs):
            env[arg.arg] = TaintState()

        yield from self._analyze_statements(function.body, path, lines, env)

    def _expression_state(self, node: ast.AST, env: Dict[str, TaintState]) -> TaintState:
        source = _source_state(node)
        if source:
            return source

        if isinstance(node, ast.Name):
            return env.get(node.id, TaintState())
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            name = _dotted_name(node)
            if isinstance(node, ast.Attribute) and name:
                base_name = name.rsplit(".", 1)[0]
                if base_name in env:
                    return env[base_name]
            if isinstance(node, ast.Subscript):
                return self._expression_state(node.value, env)
            return TaintState()
        if isinstance(node, ast.BinOp):
            return _merge_state(
                self._expression_state(node.left, env),
                self._expression_state(node.right, env),
            )
        if isinstance(node, ast.JoinedStr):
            states = [self._expression_state(value, env) for value in node.values]
            return _merge_state(*states)
        if isinstance(node, ast.FormattedValue):
            return self._expression_state(node.value, env)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return _merge_state(*(self._expression_state(item, env) for item in node.elts))
        if isinstance(node, ast.Dict):
            states = []
            for key, value in zip(node.keys, node.values):
                if key:
                    states.append(self._expression_state(key, env))
                states.append(self._expression_state(value, env))
            return _merge_state(*states)
        if isinstance(node, ast.Call):
            states = [self._expression_state(arg, env) for arg in node.args]
            states += [self._expression_state(keyword.value, env) for keyword in node.keywords]
            states.append(self._expression_state(node.func, env))
            return _merge_state(*states)
        if isinstance(node, ast.IfExp):
            return _merge_state(
                self._expression_state(node.body, env),
                self._expression_state(node.orelse, env),
            )
        return TaintState()

    def _analyze_statements(
        self,
        statements: List[ast.stmt],
        path: str,
        lines: List[str],
        env: Dict[str, TaintState],
    ) -> Iterable[dict]:
        for statement in statements:
            if isinstance(statement, ast.Assign):
                state = self._expression_state(statement.value, env)
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = state
                    elif isinstance(target, ast.Tuple):
                        for element in target.elts:
                            if isinstance(element, ast.Name):
                                env[element.id] = state
            elif isinstance(statement, ast.AnnAssign) and statement.value:
                state = self._expression_state(statement.value, env)
                if isinstance(statement.target, ast.Name):
                    env[statement.target.id] = state
            elif isinstance(statement, ast.AugAssign) and isinstance(statement.target, ast.Name):
                env[statement.target.id] = _merge_state(
                    env.get(statement.target.id, TaintState()),
                    self._expression_state(statement.value, env),
                )
            elif isinstance(statement, ast.Return):
                if statement.value:
                    self._expression_state(statement.value, env)

            yield from self._analyze_node(statement, path, lines, env)

            for child in ast.iter_child_nodes(statement):
                if isinstance(
                    child,
                    (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try),
                ):
                    yield from self._analyze_node(child, path, lines, env)

    def _analyze_node(
        self,
        node: ast.AST,
        path: str,
        lines: List[str],
        env: Dict[str, TaintState],
    ) -> Iterable[dict]:
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            sink_name = _sink_name(child)
            if sink_name is None:
                continue

            argument_states = [self._expression_state(argument, env) for argument in child.args]
            if sink_name.startswith("subprocess.") and not _is_shell_true(child):
                if len(child.args) == 1 and isinstance(child.args[0], (ast.List, ast.Tuple)):
                    continue  # Arguments are passed separately, not as shell text.

            tainted = _merge_state(*argument_states)
            if not tainted.tainted:
                continue

            rule_id, kind = SINKS[sink_name]
            severity, cwe = _SEVERITY_AND_CWE[kind]
            line, col = child.lineno, child.col_offset + 1
            yield {
                "rule_id": rule_id,
                "path": path,
                "line": line,
                "col": col,
                "severity": severity,
                "confidence": "HIGH",
                "category": PROBLEMS[kind].category,
                "title": PROBLEMS[kind].title,
                "message": describe_finding(kind, [str(tainted.origin)], sink_name),
                "impact": PROBLEMS[kind].impact,
                "snippet": _line_snippet(lines, line),
                "cwe": cwe,
                "fix_hint": PROBLEMS[kind].fix,
                "source": {"kind": tainted.origin, "line": tainted.line},
                "sink": {"kind": sink_name, "line": line},
                "trace": [
                    _trace_step(
                        "source",
                        str(tainted.origin),
                        describe_source(str(tainted.origin)),
                        tainted.line,
                        0,
                        lines,
                    ),
                    _trace_step(
                        "sink", sink_name, describe_sink(kind, sink_name), line, col, lines
                    ),
                ],
                "engine": "taint",
                "taint_mode": "balanced",
            }


def _trace_step(
    kind: str, name: str, description: str, line: int, col: int, lines: List[str]
) -> dict:
    return {
        "kind": kind,
        "description": description,
        "line": line,
        "variable": name,
        "col": col,
        "note": "",
        "snippet": lines[line - 1].strip(),
    }
