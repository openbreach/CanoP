"""Sound path-sensitive refinements for Python control-flow edges."""

import ast
import re
from typing import Iterable, Optional, Tuple

from .cfg import Edge
from .lattice import Env, Hop, extend_trace, neutralize
from .transfer import (
    TransferContext,
    _access_path,
    _is_descendant,
    _is_literal_collection,
    _path_parts,
)

_SAFE_FULLMATCH = re.compile(r"^\^?\[[A-Za-z0-9_\\\- ]+\][+*]?\$?$")
_VALIDATED_KINDS = frozenset({"sql", "cmd", "path", "xss"})


def _has_constant_collection(node: ast.AST, ctx: TransferContext) -> bool:
    if isinstance(node, ast.Name):
        return (
            node.id in ctx.module_constants
            and node.id not in ctx.params
            and node.id not in ctx.local_names
            and node.id not in ctx.aliases
        )
    return _is_literal_collection(
        node,
        allow_frozenset=_is_builtin_name("frozenset", ctx),
    )


def _type_names(node: ast.AST) -> Optional[Tuple[str, ...]]:
    nodes = node.elts if isinstance(node, ast.Tuple) else (node,)
    if not nodes:
        return None
    names: list[str] = []
    for item in nodes:
        if not isinstance(item, ast.Name) or item.id not in {
            "int",
            "float",
            "bool",
        }:
            return None
        names.append(item.id)
    return tuple(names)


def _is_builtin_name(name: str, ctx: TransferContext) -> bool:
    return (
        name not in ctx.params
        and name not in ctx.shadowed_names
        and name not in ctx.local_names
        and name not in ctx.aliases
        and name not in ctx.imports
    )


def _call_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return None if base is None else f"{base}.{node.attr}"
    return None


def _guard_kind(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        name = _call_name(node.func)
        if name:
            return name.rsplit(".", 1)[-1]
    if isinstance(node, ast.Compare) and node.ops:
        operator = node.ops[0]
        if isinstance(operator, (ast.Is, ast.IsNot)):
            return "is"
    if isinstance(node, ast.BoolOp):
        return "and" if isinstance(node.op, ast.And) else "or"
    return "comparison"


def _access_paths(node: ast.AST) -> Iterable[str]:
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            yield from _access_paths(node.func.value)
        for argument in node.args:
            yield from _access_paths(argument)
        for keyword in node.keywords:
            yield from _access_paths(keyword.value)
        return
    path = _access_path(node)
    if path is not None:
        yield path
        return
    for child in ast.iter_child_nodes(node):
        yield from _access_paths(child)


def _mark_unknown(
    node: ast.AST, env: Env, guard_name: str
) -> None:
    line = getattr(node, "lineno", 0)
    col = getattr(node, "col_offset", 0) + 1
    for variable in sorted(set(_access_paths(node))):
        parts = _path_parts(variable)
        root = parts[0]
        prefixes = [root]
        for segment in parts[1:]:
            prefix = prefixes[-1]
            prefixes.append(
                prefix + segment if segment.startswith("[") else prefix + "." + segment
            )
        keys = set(prefixes)
        for key in env:
            if (
                variable == root and _is_descendant(key, root)
            ) or _is_descendant(key, variable):
                keys.add(key)
        for key in sorted(keys):
            taint = env.get(key)
            if taint:
                env[key] = extend_trace(
                    taint,
                    Hop(line, variable, f"checked by {guard_name}", col),
                )


def _is_regex_fullmatch(
    call: ast.Call, ctx: TransferContext
) -> Optional[ast.expr]:
    if len(call.args) < 2:
        return None
    name = _call_name(call.func)
    if name is None or ctx.resolve(name) != "re.fullmatch":
        return None
    root = name.partition(".")[0]
    if root in ctx.params or root in ctx.shadowed_names:
        return None
    if not any(
        imported == "re" or imported.startswith("re.")
        for imported in ctx.imports
    ):
        return None
    pattern = call.args[0]
    if (
        not isinstance(pattern, ast.Constant)
        or not isinstance(pattern.value, str)
        or not _SAFE_FULLMATCH.fullmatch(pattern.value)
    ):
        return None
    return call.args[1]


def _apply_condition(
    node: ast.expr,
    holds: bool,
    env: Env,
    ctx: TransferContext,
) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _apply_condition(node.operand, not holds, env, ctx)

    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And) and holds:
            for value in node.values:
                _apply_condition(value, True, env, ctx)
            return True
        return False

    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        operator = node.ops[0]
        if isinstance(operator, (ast.In, ast.NotIn)) and _has_constant_collection(
            node.comparators[0], ctx
        ):
            variable = _access_path(node.left)
            if variable is None:
                return False
            valid = holds == isinstance(operator, ast.In)
            if valid:
                env[variable] = neutralize(
                    env.get(variable, frozenset()), "*"
                )
            return True

    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "isinstance"
            and _is_builtin_name("isinstance", ctx)
            and len(node.args) == 2
            and _type_names(node.args[1]) is not None
            and all(
                _is_builtin_name(name, ctx)
                for name in _type_names(node.args[1]) or ()
            )
        ):
            variable = _access_path(node.args[0])
            if variable is None:
                return False
            if holds:
                env[variable] = neutralize(
                    env.get(variable, frozenset()), "*"
                )
            return True

        if isinstance(node.func, ast.Attribute) and not node.args and not node.keywords:
            method = node.func.attr
            variable = _access_path(node.func.value)
            if variable is not None and method in {"isdigit", "isnumeric"}:
                if holds:
                    env[variable] = neutralize(
                        env.get(variable, frozenset()), "*"
                    )
                return True
            if variable is not None and method == "isalnum":
                if holds:
                    env[variable] = neutralize(
                        env.get(variable, frozenset()), _VALIDATED_KINDS
                    )
                return True

        fullmatch_value = _is_regex_fullmatch(node, ctx)
        if fullmatch_value is not None:
            variable = _access_path(fullmatch_value)
            if variable is None:
                return False
            if holds:
                env[variable] = neutralize(
                    env.get(variable, frozenset()), _VALIDATED_KINDS
                )
            return True

    _mark_unknown(node, env, _guard_kind(node))
    return False


def refine_edge(edge: Edge, env: Env, ctx: TransferContext) -> Env:
    """Apply only validators that are known to hold on this CFG edge."""
    if edge.cond is not None:
        condition, polarity = edge.cond
        _apply_condition(condition, polarity, env, ctx)
    return env
