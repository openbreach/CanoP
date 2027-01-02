"""Sound path-sensitive refinements for Python control-flow edges."""

import ast
import re
from typing import AbstractSet, Iterable, Optional, Tuple

from .cfg import Edge
from .lattice import NO_PARENT, RELATIVE, RESOLVED, Env, Hop, extend_trace, neutralize
from .transfer import (
    TransferContext,
    _access_path,
    _is_descendant,
    _is_literal_collection,
    _path_parts,
    eval_expr,
)

_SAFE_FULLMATCH = re.compile(r"^\^?\[[A-Za-z0-9_\\\- ]+\][+*]?\$?$")
_URL_PARTS = frozenset({"hostname", "netloc", "scheme"})
_URL_KINDS = frozenset({"redirect", "ssrf"})
_URL_PARSERS = frozenset({"urllib.parse.urlparse", "urllib.parse.urlsplit"})
_URL_CHECKS = frozenset(
    {"django.utils.http.url_has_allowed_host_and_scheme", "django.utils.http.is_safe_url"}
)
# Imported checks that say a URL may be redirected to, such as ``is_safe_redirect``.
_REDIRECT_CHECK_NAME = re.compile(
    r"(?:allowed|safe|trusted).*(?:host|redirect|url)|(?:host|redirect|url).*(?:allowed|safe|trusted)",
    re.IGNORECASE,
)
_VALIDATED_KINDS = frozenset({"sql", "cmd", "path", "xss"})


def _has_constant_collection(node: ast.AST, ctx: TransferContext) -> bool:
    if isinstance(node, ast.Name):
        if node.id in ctx.params or node.id in ctx.local_names:
            return False
        if node.id in ctx.aliases:
            return node.id.isupper() and node.id not in ctx.shadowed_names
        return node.id in ctx.module_constants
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


def _mark_unknown(node: ast.AST, env: Env, guard_name: str) -> None:
    line = getattr(node, "lineno", 0)
    col = getattr(node, "col_offset", 0) + 1
    for variable in sorted(set(_access_paths(node))):
        parts = _path_parts(variable)
        root = parts[0]
        prefixes = [root]
        for segment in parts[1:]:
            prefix = prefixes[-1]
            prefixes.append(prefix + segment if segment.startswith("[") else prefix + "." + segment)
        keys = set(prefixes)
        for key in env:
            if (variable == root and _is_descendant(key, root)) or _is_descendant(key, variable):
                keys.add(key)
        for key in sorted(keys):
            taint = env.get(key)
            if taint:
                env[key] = extend_trace(
                    taint,
                    Hop(line, variable, f"checked by {guard_name}", col),
                )


def _is_regex_fullmatch(call: ast.Call, ctx: TransferContext) -> Optional[ast.expr]:
    if len(call.args) < 2:
        return None
    name = _call_name(call.func)
    if name is None or ctx.resolve(name) != "re.fullmatch":
        return None
    root = name.partition(".")[0]
    if root in ctx.params or root in ctx.shadowed_names:
        return None
    if not any(imported == "re" or imported.startswith("re.") for imported in ctx.imports):
        return None
    pattern = call.args[0]
    if (
        not isinstance(pattern, ast.Constant)
        or not isinstance(pattern.value, str)
        or not _SAFE_FULLMATCH.fullmatch(pattern.value)
    ):
        return None
    return call.args[1]


def _add_facts(node: ast.AST, facts: AbstractSet[str], env: Env) -> bool:
    variable = _access_path(node)
    if variable is None:
        return False
    env[variable] = neutralize(env.get(variable, frozenset()), facts)
    return True


def _resolved_name(node: ast.AST, ctx: TransferContext) -> str:
    name = _call_name(node)
    return "" if name is None else ctx.resolve(name)


def _parsed_url(node: ast.AST, ctx: TransferContext) -> Optional[ast.expr]:
    """Return the URL whose host ``node`` holds, as in ``urlparse(url).netloc``."""
    if not isinstance(node, ast.Attribute) or node.attr not in {"hostname", "netloc"}:
        return None
    parsed = node.value
    if isinstance(parsed, ast.Name) and ctx.scope is not None:
        name = parsed.id
        bindings = [
            item
            for item in ast.walk(ctx.scope)
            if isinstance(item, ast.Name) and item.id == name and isinstance(item.ctx, ast.Store)
        ]
        values = [
            item.value
            for item in ast.walk(ctx.scope)
            if isinstance(item, ast.Assign)
            and any(target is binding for target in item.targets for binding in bindings)
        ]
        if len(bindings) != 1 or len(values) != 1:
            return None
        parsed = values[0]
    if (
        not isinstance(parsed, ast.Call)
        or not parsed.args
        or _resolved_name(parsed.func, ctx) not in _URL_PARSERS
    ):
        return None
    url = parsed.args[0]
    if not isinstance(url, ast.Name) or ctx.scope is None:
        return url
    # A URL changed after it was parsed has not been checked.
    changed = any(
        isinstance(item, ast.Name)
        and item.id == url.id
        and isinstance(item.ctx, ast.Store)
        and item.lineno > parsed.lineno
        for item in ast.walk(ctx.scope)
    )
    return None if changed else url


def _is_allowlist(node: ast.AST, ctx: TransferContext) -> bool:
    name = _call_name(node)
    return _has_constant_collection(node, ctx) or (
        name is not None and "." in name and name.rpartition(".")[2].isupper()
    )


def _path_inside(node: ast.AST, ctx: TransferContext) -> Optional[ast.expr]:
    """Return the path whose folder ``node`` is, as in ``path.resolve().parent``."""
    if not isinstance(node, ast.Attribute) or node.attr != "parent" or "pathlib" not in ctx.imports:
        return None
    path = node.value
    if (
        isinstance(path, ast.Call)
        and isinstance(path.func, ast.Attribute)
        and path.func.attr in {"absolute", "resolve"}
    ):
        path = path.func.value
    return path


def _check_compare(
    node: ast.Compare, holds: bool, env: Env, ctx: TransferContext
) -> Optional[bool]:
    """Apply path and URL checks, or return None for other comparisons."""
    operator, left, right = node.ops[0], node.left, node.comparators[0]
    if isinstance(operator, (ast.In, ast.NotIn)):
        contained = holds == isinstance(operator, ast.In)
        if isinstance(left, ast.Constant) and left.value == "'":
            return True if contained else _add_facts(right, {"xpath"}, env)
        if isinstance(left, ast.Constant) and left.value in {"..", "../", "/"}:
            if contained:
                return _access_path(right) is not None
            facts = {NO_PARENT, RELATIVE} if left.value == "/" else {NO_PARENT}
            return _add_facts(right, facts, env)
        url = _parsed_url(left, ctx)
        if url is not None and _is_allowlist(right, ctx):
            return _add_facts(url, _URL_KINDS, env) if contained else True
    if isinstance(operator, (ast.Eq, ast.NotEq)):
        equal = holds == isinstance(operator, ast.Eq)
        url = _parsed_url(left, ctx)
        if url is not None and isinstance(right, ast.Constant) and right.value:
            return _add_facts(url, _URL_KINDS, env) if equal else True
        for folder, expected in ((left, right), (right, left)):
            path = _path_inside(folder, ctx)
            if path is not None and not eval_expr(expected, dict(env), ctx):
                return _add_facts(path, {"path"}, env) if equal else True
    return None


def _check_any(node: ast.Call, holds: bool, env: Env, ctx: TransferContext) -> Optional[bool]:
    """Apply ``any(check(value, item) for item in items)``, where one check must hold."""
    if not isinstance(node.func, ast.Name) or node.func.id != "any" or len(node.args) != 1:
        return None
    generator = node.args[0]
    if not isinstance(generator, ast.GeneratorExp) or not _is_builtin_name("any", ctx):
        return None
    checked = dict(env)
    if not _apply_condition(generator.elt, True, checked, ctx):
        return None
    bound = {
        item.id
        for comprehension in generator.generators
        for item in ast.walk(comprehension.target)
        if isinstance(item, ast.Name)
    }
    if holds:
        env.update(
            {name: taint for name, taint in checked.items() if _path_parts(name)[0] not in bound}
        )
    return True


def _check_call(node: ast.Call, holds: bool, env: Env, ctx: TransferContext) -> Optional[bool]:
    """Apply path and URL checks, or return None for other calls."""
    name = _resolved_name(node.func, ctx)
    imported = (_call_name(node.func) or "").partition(".")[0] in ctx.aliases
    if node.args and (
        name in _URL_CHECKS
        or (imported and _REDIRECT_CHECK_NAME.search(name.rpartition(".")[2]) is not None)
    ):
        return _add_facts(node.args[0], {"redirect"}, env) if holds else True
    if name == "os.path.isabs" and node.args:
        return True if holds else _add_facts(node.args[0], {RELATIVE}, env)
    if not isinstance(node.func, ast.Attribute) or not node.args:
        return None
    value, method = node.func.value, node.func.attr
    if isinstance(value, ast.Call) and _resolved_name(value.func, ctx) in {"str", "os.fspath"}:
        value = value.args[0] if value.args else value
    if method == "startswith":
        prefix = node.args[0]
        if isinstance(prefix, ast.Constant) and prefix.value == "/":
            return True if holds else _add_facts(value, {RELATIVE}, env)
    if method in {"startswith", "is_relative_to"}:
        # Only meaningful once ".." has been resolved away.
        variable = _access_path(value)
        taint = env.get(variable or "", frozenset())
        if taint and all(RESOLVED in item.neutralized for item in taint):
            return _add_facts(value, {"path"}, env) if holds else True
    return None


def _only_checks_presence(node: ast.expr) -> bool:
    """Match ``if value`` and ``value is None``, which say nothing about the content."""
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        other = node.comparators[0]
        if isinstance(node.left, ast.Attribute) and node.left.attr in _URL_PARTS:
            return False
        return (
            isinstance(other, ast.Constant)
            and other.value in (None, "")
            and _access_path(node.left) is not None
        )
    if isinstance(node, ast.Attribute) and node.attr in _URL_PARTS:
        return False
    return isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))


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
        if isinstance(node.op, ast.Or) and not holds:
            for value in node.values:
                _apply_condition(value, False, env, ctx)
            return True
        return False

    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        checked = _check_compare(node, holds, env, ctx)
        if checked is not None:
            return checked
        operator = node.ops[0]
        if isinstance(operator, (ast.In, ast.NotIn)) and _has_constant_collection(
            node.comparators[0], ctx
        ):
            variable = _access_path(node.left)
            if variable is None:
                return False
            valid = holds == isinstance(operator, ast.In)
            if valid:
                env[variable] = neutralize(env.get(variable, frozenset()), "*")
            return True

    if isinstance(node, ast.Call):
        checked = _check_any(node, holds, env, ctx)
        if checked is None:
            checked = _check_call(node, holds, env, ctx)
        if checked is not None:
            return checked
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "isinstance"
            and _is_builtin_name("isinstance", ctx)
            and len(node.args) == 2
            and _type_names(node.args[1]) is not None
            and all(_is_builtin_name(name, ctx) for name in _type_names(node.args[1]) or ())
        ):
            variable = _access_path(node.args[0])
            if variable is None:
                return False
            if holds:
                env[variable] = neutralize(env.get(variable, frozenset()), "*")
            return True

        if isinstance(node.func, ast.Attribute) and not node.args and not node.keywords:
            method = node.func.attr
            variable = _access_path(node.func.value)
            if variable is not None and method in {"isdigit", "isnumeric"}:
                if holds:
                    env[variable] = neutralize(env.get(variable, frozenset()), "*")
                return True
            if variable is not None and method == "isalnum":
                if holds:
                    env[variable] = neutralize(env.get(variable, frozenset()), _VALIDATED_KINDS)
                return True

        fullmatch_value = _is_regex_fullmatch(node, ctx)
        if fullmatch_value is not None:
            variable = _access_path(fullmatch_value)
            if variable is None:
                return False
            if holds:
                env[variable] = neutralize(env.get(variable, frozenset()), _VALIDATED_KINDS)
            return True

    if not _only_checks_presence(node):
        _mark_unknown(node, env, _guard_kind(node))
    return False


def refine_edge(edge: Edge, env: Env, ctx: TransferContext) -> Env:
    """Apply only validators that are known to hold on this CFG edge."""
    if edge.cond is not None:
        condition, polarity = edge.cond
        _apply_condition(condition, polarity, env, ctx)
    return env
