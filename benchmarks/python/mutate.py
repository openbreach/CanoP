"""Check that rewrites which keep a program's meaning also keep the scan results.

Every distinct single-function benchmark case is rewritten in several ways. A vulnerable
case must still be reported with the same rule, and a safe case must stay silent.
"""

from __future__ import annotations

import argparse
import ast
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Callable, Iterator, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from benchmarks.python.run import Case, load_cases  # noqa: E402

Mutation = Callable[[ast.Module], bool]


class _Rename(ast.NodeTransformer):
    def __init__(self, names: dict[str, str]) -> None:
        self.names = names

    def visit_Name(self, node: ast.Name) -> ast.Name:
        node.id = self.names.get(node.id, node.id)
        return node


def _new_name(name: str, word: str) -> str:
    # Keep the case, because constants are recognized by it.
    return f"{word.upper()}_{name}" if name.isupper() else f"{word}_{name}"


def rename_variables(tree: ast.Module) -> bool:
    """Give every assigned variable another name."""
    names = {
        node.id: _new_name(node.id, "renamed")
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }
    _Rename(names).visit(tree)
    return bool(names)


def alias_imports(tree: ast.Module) -> bool:
    """Import everything under another name."""
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                if item.name == "*" or (isinstance(node, ast.Import) and "." in item.name):
                    continue
                old = item.asname or item.name
                item.asname = names[old] = _new_name(old, "aliased")
    _Rename(names).visit(tree)
    return bool(names)


def add_variables(tree: ast.Module) -> bool:
    """Pass the first argument of each statement's call through two variables."""
    changed = False
    for parent in list(ast.walk(tree)):
        body = getattr(parent, "body", None)
        if not isinstance(body, list):
            continue
        result: list[ast.stmt] = []
        for statement in body:
            value = getattr(statement, "value", None)
            if (
                isinstance(statement, (ast.Assign, ast.Expr, ast.Return))
                and isinstance(value, ast.Call)
                and value.args
                and not isinstance(value.args[0], (ast.Constant, ast.Starred))
            ):
                first, second = f"first_{len(result)}", f"second_{len(result)}"
                result.append(ast.Assign([ast.Name(first, ast.Store())], value.args[0]))
                result.append(
                    ast.Assign([ast.Name(second, ast.Store())], ast.Name(first, ast.Load()))
                )
                value.args[0] = ast.Name(second, ast.Load())
                changed = True
            result.append(statement)
        parent.body = result  # type: ignore[attr-defined]
    return changed


def wrap_in_route(tree: ast.Module) -> bool:
    """Move module-level code into a Flask view."""
    if any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return False
    imports = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    others = [node for node in tree.body if node not in imports]
    view = ast.parse(
        "from flask import Flask\n"
        "mutated_app = Flask(__name__)\n"
        '@mutated_app.route("/mutated")\n'
        "def mutated_view():\n"
        '    return "done"\n'
    ).body
    assert isinstance(view[-1], ast.FunctionDef)
    view[-1].body[:0] = others
    tree.body = [*imports, *view]
    return True


MUTATIONS: dict[str, Mutation] = {
    "rename variables": rename_variables,
    "alias imports": alias_imports,
    "add variables": add_variables,
    "wrap in a Flask route": wrap_in_route,
}


# Safe cases that are wrongly reported once rewritten. Remove an entry when it is fixed.
KNOWN_FAILURES = {
    # An argument list kept in a variable is not recognized as a list.
    ("add variables", "cmd/safe_01.py"),
    ("add variables", "cmd/safe_04_control_04.py"),
    ("add variables", "cmd/safe_08_control_08.py"),
    # Parameter types are recognized by the name used in the file.
    ("alias imports", "path/safe_16_uuid_parameter.py"),
}


def mutate(source: str, line: Optional[int], mutation: Mutation) -> Optional[tuple[str, int]]:
    """Return the rewritten source and its new expected line, or None if nothing changed."""
    tree = ast.parse(source)
    sink = None
    if line is not None:
        statements = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.stmt) and node.lineno <= line <= (node.end_lineno or 0)
        ]
        sink = max(statements, key=lambda node: node.lineno)
    if not mutation(tree):
        return None
    text = ast.unparse(ast.fix_missing_locations(tree)) + "\n"
    if sink is None:
        return text, 0
    # Parsing the new text again visits the same nodes in the same order.
    position = next(index for index, node in enumerate(ast.walk(tree)) if node is sink)
    moved = list(ast.walk(ast.parse(text)))[position]
    if not isinstance(moved, type(sink)):
        raise RuntimeError(f"lost track of the sink in:\n{text}")
    return text, moved.lineno  # type: ignore[attr-defined]


def distinct_cases() -> Iterator[Case]:
    seen = set()
    for case in load_cases():
        source = case.path.read_text(encoding="utf-8")
        if case.scope == "intra" and source not in seen:
            seen.add(source)
            yield case


def run() -> tuple[dict[str, Counter[str]], dict[tuple[str, str], str]]:
    """Scan every mutant and return the totals per mutation and the failures."""
    from canop.taint.engine import TaintEngine

    expected: dict[str, tuple[str, Case, Counter[tuple[int, str]]]] = {}
    with tempfile.TemporaryDirectory(prefix="canop-mutants-") as directory:
        root = Path(directory)
        for number, case in enumerate(distinct_cases()):
            source = case.path.read_text(encoding="utf-8")
            for index, (name, mutation) in enumerate(MUTATIONS.items()):
                result = mutate(source, case.expected_line, mutation)
                if result is None:
                    continue
                text, line = result
                mutant = f"mutant_{number:03d}_{index}.py"
                (root / mutant).write_text(text, encoding="utf-8")
                wanted = Counter([(line, case.expected_rule or "")] if line else [])
                expected[mutant] = (name, case, wanted)
        found: dict[str, Counter[tuple[int, str]]] = {name: Counter() for name in expected}
        for finding in TaintEngine().analyze_files(root):
            found[finding["path"]][finding["line"], finding["rule_id"]] += 1

    totals: dict[str, Counter[str]] = {name: Counter() for name in MUTATIONS}
    failures = {}
    for mutant, (name, case, wanted) in expected.items():
        label = "vulnerable" if wanted else "safe"
        totals[name][label] += 1
        if found[mutant] == wanted:
            totals[name][f"{label} ok"] += 1
        else:
            failures[name, f"{case.kind}/{case.path.name}"] = (
                f"expected {dict(wanted)}, got {dict(found[mutant])}"
            )
    return totals, failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="fail unless only known results change"
    )
    args = parser.parse_args()
    totals, failures = run()
    for name, count in totals.items():
        print(
            f"{name}: {count['vulnerable ok']}/{count['vulnerable']} vulnerable still found, "
            f"{count['safe ok']}/{count['safe']} safe still silent"
        )
    for key, detail in failures.items():
        known = " (known)" if key in KNOWN_FAILURES else ""
        print(f"  {key[0]}: {key[1]} {detail}{known}")
    fixed = KNOWN_FAILURES - failures.keys()
    for name, path in sorted(fixed):
        print(f"  {name}: {path} now passes; remove it from KNOWN_FAILURES")
    return 1 if args.check and failures.keys() != KNOWN_FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
