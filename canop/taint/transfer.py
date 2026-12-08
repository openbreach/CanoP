"""Python AST taint transfer and post-fixpoint sink collection."""

import ast
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .lattice import (
    CLEAN,
    Env,
    Hop,
    Item,
    Origin,
    Taint,
    extend_trace,
    is_hit,
    join,
    neutralize,
)
from .python_models import ImportMap, is_clean_context_call
from .specs import SinkSpec, TaintSpecs

_NOT_CONSTANT = object()


@dataclass
class TransferContext:
    specs: TaintSpecs
    imports: Set[str]
    aliases: Dict[str, str]
    params: Set[str]
    module_constants: Set[str]
    shadowed_names: Set[str]
    local_names: Set[str]
    taint_mode: str = "balanced"
    module: Optional[ast.Module] = None

    @classmethod
    def from_module(
        cls, module: ast.Module, scope: Optional[ast.AST] = None,
        specs: Optional[TaintSpecs] = None,
        import_map: Optional[ImportMap] = None,
        taint_mode: str = "balanced",
    ) -> "TransferContext":
        from pathlib import Path

        if import_map is None:
            import_map = ImportMap.build(module)
        params: Set[str] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = scope.args
            params.update(
                arg.arg
                for arg in (
                    *args.posonlyargs,
                    *args.args,
                    *args.kwonlyargs,
                )
            )
            if args.vararg is not None:
                params.add(args.vararg.arg)
            if args.kwarg is not None:
                params.add(args.kwarg.arg)
        local_names: Set[str] = set()
        local_assigned_names: Set[str] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            local_assigned_names = _assigned_names(scope)
            local_names = _assigned_names(scope, include_imports=True)
        shadowed_names = _assigned_names(module) | local_assigned_names
        module_constants = _module_collection_constants(module)
        if specs is None:
            specs = TaintSpecs.load(Path(__file__).parents[1] / "rules")
        return cls(
            specs,
            set(import_map.imports),
            dict(import_map.aliases),
            params,
            module_constants,
            shadowed_names,
            local_names,
            taint_mode,
            module,
        )

    def resolve(self, dotted: str) -> str:
        root, separator, suffix = dotted.partition(".")
        if root in self.params or root not in self.aliases:
            return dotted
        canonical = self.aliases[root]
        return canonical + (separator + suffix if separator else "")


@dataclass(frozen=True)
class RawFinding:
    rule_id: str
    spec: SinkSpec
    node: ast.Call
    hits: Tuple[Item, ...]
    trace: Tuple[Hop, ...]


def _dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return None if base is None else f"{base}.{node.attr}"
    return None


def _node_name(node: ast.AST) -> str:
    name = _dotted_name(node)
    if name:
        return name
    if isinstance(node, ast.Subscript):
        return _node_name(node.value)
    return ""


def _assigned_names(
    scope: ast.AST, include_imports: bool = False
) -> Set[str]:
    names: Set[str] = set()
    stack = [scope]
    while stack:
        node = stack.pop()
        if node is not scope and isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif include_imports and isinstance(node, ast.Import):
            names.update(
                item.asname or item.name.split(".", 1)[0]
                for item in node.names
            )
        elif include_imports and isinstance(node, ast.ImportFrom):
            names.update(
                item.asname or item.name
                for item in node.names
                if item.name != "*"
            )
        stack.extend(ast.iter_child_nodes(node))
    return names


def _is_literal_collection(node: ast.AST, allow_frozenset: bool = True) -> bool:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        try:
            ast.literal_eval(node)
        except (ValueError, TypeError, SyntaxError):
            return False
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "frozenset"
        and allow_frozenset
        and len(node.args) <= 1
        and not node.keywords
        and (not node.args or _is_literal_collection(node.args[0], allow_frozenset))
    )


def _module_bound_names(module: ast.Module) -> Set[str]:
    return _assigned_names(module, include_imports=True)


def _module_collection_constants(module: ast.Module) -> Set[str]:
    constants: Set[str] = set()
    bound_names = _module_bound_names(module)
    for statement in module.body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
            value = statement.value
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
            value = statement.value
        else:
            names = _assigned_names(statement)
            constants.difference_update(names)
            continue
        names = [target.id for target in targets if isinstance(target, ast.Name)]
        if not names:
            continue
        if value is not None and _is_literal_collection(
            value, allow_frozenset="frozenset" not in bound_names
        ):
            constants.update(names)
        else:
            constants.difference_update(names)
    aliases: Dict[str, Set[str]] = {}
    for node in ast.walk(module):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name):
            targets = node.targets
            value_name = node.value.id
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.value, ast.Name)
        ):
            targets = [node.target]
            value_name = node.value.id
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                aliases.setdefault(target.id, set()).add(value_name)

    def aliased_names(name: str, seen: Optional[Set[str]] = None) -> Set[str]:
        seen = set() if seen is None else seen
        if name in seen:
            return set()
        seen.add(name)
        result = {name}
        for source in aliases.get(name, set()):
            result.update(aliased_names(source, seen))
        return result

    mutated_names: Set[str] = set()
    for node in ast.walk(module):
        mutated_name: Optional[str] = None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            mutated_name = _target_root(node.func.value)
        elif isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            mutated_name = _target_root(node)
        elif isinstance(node, ast.Global):
            mutated_names.update(node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Del):
            mutated_name = node.id
        if mutated_name is not None:
            mutated_names.add(mutated_name)
    for name in mutated_names:
        constants.difference_update(aliased_names(name))
    return constants


def _access_path(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _access_path(node.value)
        if base is None or _path_depth(base) >= 2:
            return None
        return f"{base}.{node.attr}"
    if isinstance(node, ast.Subscript):
        base = _access_path(node.value)
        key = _constant_key(node.slice)
        if base is None or _path_depth(base) >= 2 or key is _NOT_CONSTANT:
            return None
        return f"{base}[{key!r}]"
    return None


def _constant_key(node: ast.AST) -> object:
    try:
        value = ast.literal_eval(node)
        hash(value)
    except (ValueError, TypeError, SyntaxError):
        return _NOT_CONSTANT
    return value


def _path_depth(path: str) -> int:
    return len(_path_parts(path)) - 1


def _path_root(path: str) -> str:
    return _path_parts(path)[0]


def _path_parts(path: str) -> List[str]:
    parts = []
    start = 0
    quote = None
    escaped = False
    for index, character in enumerate(path):
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {"'", '"'}:
            quote = character
        elif character == "." or character == "[":
            if index > start:
                parts.append(path[start:index])
            start = index + (1 if character == "." else 0)
    if start < len(path):
        parts.append(path[start:])
    return parts


def _is_descendant(path: str, parent: str) -> bool:
    return path.startswith(parent + ".") or path.startswith(parent + "[")


def _descendant_keys(env: Env, parent: str) -> Iterable[str]:
    return (
        key
        for key in env
        if _is_descendant(key, parent)
    )


def _read_path(path: str, env: Env) -> Taint:
    parts = _path_parts(path)
    root = parts[0]
    result = env.get(root, CLEAN)
    prefix = root
    for segment in parts[1:]:
        prefix += segment if segment.startswith("[") else "." + segment
        result = join(result, env.get(prefix, CLEAN))
    for key in _descendant_keys(env, path):
        result = join(result, env[key])
    return result


def _source_taint(spec, node: ast.AST) -> Taint:
    line = getattr(node, "lineno", 0)
    col = getattr(node, "col_offset", 0)
    item = Item(
        spec.label,
        Origin(spec.label, spec.kind, line, col),
        frozenset(),
        (Hop(line, spec.label, "source", col + 1),),
    )
    return frozenset({item})


def _record_hop(
    taint: Taint, node: ast.AST, variable: str, note: str
) -> Taint:
    if not taint:
        return CLEAN
    return extend_trace(
        taint,
        Hop(
            getattr(node, "lineno", 0),
            variable,
            note,
            getattr(node, "col_offset", -1) + 1,
        ),
    )


def _expr_label(node: ast.AST) -> str:
    name = _node_name(node)
    if name:
        return name
    return type(node).__name__


def _join_expressions(
    expressions: Iterable[ast.AST], env: Env, ctx: TransferContext, node: ast.AST
) -> Taint:
    result = CLEAN
    for expression in expressions:
        result = join(result, eval_expr(expression, env, ctx))
    return _record_hop(result, node, _expr_label(node), "propagation")


def _call_arguments(call: ast.Call) -> Tuple[ast.expr, ...]:
    return tuple(call.args) + tuple(keyword.value for keyword in call.keywords)


def _match_sanitizer(dotted: str, ctx: TransferContext):
    root = dotted.partition(".")[0]
    if root in ctx.params:
        return None
    canonical = ctx.resolve(dotted)
    spec = ctx.specs.match_sanitizer(canonical)
    if spec is None:
        return None
    if canonical in {"int", "float", "bool"}:
        return spec
    if any(
        canonical.startswith(imported + ".") or canonical == imported
        for imported in ctx.imports
    ):
        return spec
    return None


def eval_expr(expr: ast.AST, env: Env, ctx: TransferContext) -> Taint:
    """Evaluate an expression to taint, applying source and sanitizer models."""
    if isinstance(expr, ast.Constant):
        return CLEAN
    if isinstance(expr, ast.Name):
        return _read_path(expr.id, env)
    if isinstance(expr, ast.Compare):
        for child in (expr.left, *expr.comparators):
            eval_expr(child, env, ctx)
        return CLEAN
    if isinstance(expr, (ast.Attribute, ast.Subscript)):
        dotted = _node_name(expr)
        if dotted:
            source = ctx.specs.match_source(dotted, "attr", ctx)
            if source is not None:
                return _source_taint(source, expr)
        if isinstance(expr, ast.Subscript):
            path = _access_path(expr)
            if path is not None:
                result = _read_path(path, env)
            else:
                base_path = _access_path(expr.value)
                result = (
                    _read_path(base_path, env)
                    if base_path is not None
                    else eval_expr(expr.value, env, ctx)
                )
            eval_expr(expr.slice, env, ctx)
        else:
            path = _access_path(expr)
            result = (
                _read_path(path, env)
                if path is not None
                else eval_expr(expr.value, env, ctx)
            )
        return _record_hop(result, expr, _expr_label(expr), "propagation")
    if isinstance(expr, ast.Call):
        dotted = _node_name(expr.func)
        if dotted:
            source = ctx.specs.match_source(dotted, "call", ctx)
            if source is not None:
                return _source_taint(source, expr)

            sanitizer = _match_sanitizer(dotted, ctx)
            if sanitizer is not None:
                value = eval_expr(expr.args[0], env, ctx) if expr.args else CLEAN
                canonical = ctx.resolve(dotted)
                if canonical in {"int", "float", "bool"}:
                    return CLEAN
                return _record_hop(
                    neutralize(value, sanitizer.neutralizes),
                    expr,
                    dotted,
                    "sanitizer",
                )

            method = expr.func.attr if isinstance(expr.func, ast.Attribute) else None
            canonical = ctx.resolve(dotted)
            root = dotted.partition(".")[0]
            if ctx.specs.is_clean_call(canonical, method) and (
                method is not None or root not in ctx.params
            ):
                return CLEAN

            result = CLEAN
            if isinstance(expr.func, ast.Attribute):
                result = join(result, eval_expr(expr.func.value, env, ctx))
            for argument in _call_arguments(expr):
                result = join(result, eval_expr(argument, env, ctx))
            return _record_hop(result, expr, dotted, "call propagation")

        expressions = []
        if isinstance(expr.func, ast.Attribute):
            expressions.append(expr.func.value)
        expressions.extend(_call_arguments(expr))
        return _join_expressions(expressions, env, ctx, expr)
    if isinstance(expr, ast.Lambda):
        return CLEAN
    if isinstance(expr, ast.NamedExpr):
        value = eval_expr(expr.value, env, ctx)
        _bind_target(
            expr.target,
            value,
            env,
            expr,
            "named expression",
            expression=expr.value,
            ctx=ctx,
        )
        return value
    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        local_env = dict(env)
        result = CLEAN
        for generator in expr.generators:
            iterable_taint = eval_expr(generator.iter, local_env, ctx)
            _bind_target(
                generator.target,
                iterable_taint,
                local_env,
                generator,
                "comprehension iteration",
                ctx=ctx,
            )
            for condition in generator.ifs:
                eval_expr(condition, local_env, ctx)
        if isinstance(expr, ast.DictComp):
            key_taint = eval_expr(expr.key, local_env, ctx)
            value_taint = eval_expr(expr.value, local_env, ctx)
            result = join(join(key_taint, value_taint), CLEAN)
        else:
            result = join(
                eval_expr(expr.elt, local_env, ctx),
                join(
                    eval_expr(expr.generators[0].iter, env, ctx)
                    if expr.generators else CLEAN,
                    CLEAN,
                ),
            )
        return _record_hop(result, expr, "comprehension", "comprehension")
    if isinstance(expr, ast.Dict):
        return _join_expressions(
            (item for pair in zip(expr.keys, expr.values) for item in pair if item),
            env,
            ctx,
            expr,
        )
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return _join_expressions(expr.elts, env, ctx, expr)
    if isinstance(expr, ast.JoinedStr):
        return _join_expressions(expr.values, env, ctx, expr)
    if isinstance(expr, ast.FormattedValue):
        expressions = [expr.value]
        if expr.format_spec is not None:
            expressions.append(expr.format_spec)
        return _join_expressions(expressions, env, ctx, expr)
    if isinstance(expr, ast.IfExp):
        return _join_expressions(
            (expr.test, expr.body, expr.orelse), env, ctx, expr
        )
    if isinstance(expr, ast.BoolOp):
        return _join_expressions(expr.values, env, ctx, expr)
    if isinstance(expr, ast.BinOp):
        return _join_expressions((expr.left, expr.right), env, ctx, expr)
    if isinstance(expr, ast.UnaryOp):
        return _join_expressions((expr.operand,), env, ctx, expr)
    if isinstance(expr, ast.Starred):
        return _join_expressions((expr.value,), env, ctx, expr)
    if isinstance(expr, ast.Await):
        return _join_expressions((expr.value,), env, ctx, expr)
    if isinstance(expr, (ast.Yield, ast.YieldFrom)):
        values = () if expr.value is None else (expr.value,)
        return _join_expressions(values, env, ctx, expr)
    if isinstance(expr, ast.Slice):
        return _join_expressions(
            (part for part in (expr.lower, expr.upper, expr.step) if part is not None),
            env,
            ctx,
            expr,
        )
    if isinstance(expr, ast.Expression):
        return eval_expr(expr.body, env, ctx)

    return CLEAN


def _set_field(
    path: str,
    value: Taint,
    env: Env,
    node: ast.AST,
    note: str,
) -> None:
    root = _path_root(path)
    if path not in env and sum(1 for _ in _descendant_keys(env, root)) >= 64:
        collapsed = join(
            env.get(root, CLEAN),
            _record_hop(value, node, root, note),
        )
        for key in list(_descendant_keys(env, root)):
            collapsed = join(collapsed, env.pop(key))
        env[root] = collapsed
        return
    _clear_descendants(env, path)
    env[path] = _record_hop(value, node, path, note)


def _clear_descendants(env: Env, path: str) -> None:
    for key in list(_descendant_keys(env, path)):
        env.pop(key, None)


def _dict_key(node: Optional[ast.expr]) -> Optional[str]:
    if node is None:
        return None
    value = _constant_key(node)
    if value is _NOT_CONSTANT:
        return None
    return f"[{value!r}]"


def _bind_dict_literal(
    path: str,
    expression: ast.Dict,
    env: Env,
    ctx: TransferContext,
    node: ast.AST,
    note: str,
) -> None:
    whole = CLEAN
    for key, value in zip(expression.keys, expression.values):
        if key is None:
            whole = join(whole, eval_expr(value, env, ctx))
            continue
        segment = _dict_key(key)
        if segment is None:
            whole = join(
                join(whole, eval_expr(key, env, ctx)),
                eval_expr(value, env, ctx),
            )
            continue
        field_path = path + segment
        if _path_depth(field_path) > 2:
            whole = join(whole, eval_expr(value, env, ctx))
        elif isinstance(value, ast.Dict):
            _set_field(field_path, CLEAN, env, node, note)
            _bind_dict_literal(field_path, value, env, ctx, node, note)
        else:
            _set_field(
                field_path,
                eval_expr(value, env, ctx),
                env,
                node,
                note,
            )
    if whole:
        env[path] = join(env.get(path, CLEAN), _record_hop(whole, node, path, note))


def _target_root(target: ast.AST) -> Optional[str]:
    path = _access_path(target)
    if path is not None:
        return _path_root(path)
    while isinstance(target, (ast.Attribute, ast.Subscript)):
        target = target.value
    return target.id if isinstance(target, ast.Name) else None


def _bind_target(
    target: ast.AST,
    value: Taint,
    env: Env,
    node: ast.AST,
    note: str = "assignment",
    expression: Optional[ast.AST] = None,
    ctx: Optional[TransferContext] = None,
) -> None:
    if isinstance(target, ast.Name):
        _clear_descendants(env, target.id)
        if isinstance(expression, ast.Dict) and ctx is not None:
            env[target.id] = CLEAN
            _bind_dict_literal(target.id, expression, env, ctx, node, note)
        else:
            env[target.id] = _record_hop(value, node, target.id, note)
    elif isinstance(target, (ast.Tuple, ast.List)):
        child_note = "unpack" if note == "assignment" else note
        for child in target.elts:
            _bind_target(child, value, env, node, child_note)
    elif isinstance(target, (ast.Attribute, ast.Subscript)):
        path = _access_path(target)
        if path is not None and path != _path_root(path):
            if isinstance(expression, ast.Dict) and ctx is not None:
                _clear_descendants(env, path)
                _set_field(path, CLEAN, env, node, note)
                _bind_dict_literal(path, expression, env, ctx, node, note)
            else:
                _set_field(path, value, env, node, note)
        else:
            base_path = _access_path(target.value)
            root = _target_root(target)
            if root is not None:
                whole_key = base_path or root
                env[whole_key] = join(env.get(whole_key, CLEAN), value)


def transfer_node(node, env: Env, ctx: TransferContext) -> Env:
    """Apply one CFG node's transfer function in-place."""
    statement = node.ast
    if isinstance(statement, ast.Assign):
        value = eval_expr(statement.value, env, ctx)
        for target in statement.targets:
            _bind_target(
                target,
                value,
                env,
                statement,
                expression=statement.value,
                ctx=ctx,
            )
    elif isinstance(statement, ast.AnnAssign):
        if statement.value is not None:
            _bind_target(
                statement.target,
                eval_expr(statement.value, env, ctx),
                env,
                statement,
                expression=statement.value,
                ctx=ctx,
            )
    elif isinstance(statement, ast.AugAssign):
        value = join(
            _eval_target_value(statement.target, env, ctx),
            eval_expr(statement.value, env, ctx),
        )
        _bind_target(
            statement.target,
            value,
            env,
            statement,
            "augmented assignment",
            ctx=ctx,
        )
    elif isinstance(statement, ast.Delete):
        for target in statement.targets:
            path = _access_path(target)
            if isinstance(target, ast.Name):
                env.pop(target.id, None)
                _clear_descendants(env, target.id)
            elif path is not None and path != _path_root(path):
                _clear_descendants(env, path)
                env.pop(path, None)
    elif node.kind == "forbind" and isinstance(statement, (ast.For, ast.AsyncFor)):
        value = eval_expr(statement.iter, env, ctx)
        _bind_target(statement.target, value, env, statement, "for iteration")
    elif node.kind == "withenter" and isinstance(statement, ast.withitem):
        value = eval_expr(statement.context_expr, env, ctx)
        if statement.optional_vars is not None:
            dotted = _node_name(statement.context_expr)
            if isinstance(statement.context_expr, ast.Call):
                dotted = _node_name(statement.context_expr.func)
            if dotted and is_clean_context_call(dotted):
                value = CLEAN
            _bind_target(statement.optional_vars, value, env, statement, "with entry")
    elif node.kind == "exceptbind" and isinstance(statement, ast.ExceptHandler):
        if statement.name:
            value = CLEAN
            if ctx.taint_mode == "deep" and ctx.module is not None:
                for node in ast.walk(ctx.module):
                    try_handlers = getattr(node, "handlers", ())
                    if statement not in try_handlers:
                        continue
                    try:
                        body = node.body
                    except AttributeError:
                        continue
                    for child in body:
                        for call in ast.walk(child):
                            if isinstance(call, ast.Call):
                                dotted = _node_name(call.func)
                                if dotted and ctx.specs.match_source(dotted, "call", ctx):
                                    value = join(value, eval_expr(call, env, ctx))
            env[statement.name] = value
    else:
        _eval_side_effects(statement, env, ctx)
    return env


def _eval_target_value(target: ast.AST, env: Env, ctx: TransferContext) -> Taint:
    if isinstance(target, ast.Name):
        return env.get(target.id, CLEAN)
    if isinstance(target, (ast.Attribute, ast.Subscript)):
        return eval_expr(target, env, ctx)
    return CLEAN


def _eval_side_effects(node: ast.AST, env: Env, ctx: TransferContext) -> None:
    for expression in _statement_expressions(node):
        eval_expr(expression, env, ctx)


def _statement_expressions(node: ast.AST) -> Iterable[ast.expr]:
    if isinstance(node, ast.expr):
        yield node
    elif isinstance(node, ast.Return) and node.value is not None:
        yield node.value
    elif isinstance(node, ast.Assert):
        yield node.test
        if node.msg is not None:
            yield node.msg
    elif isinstance(node, ast.Expr):
        yield node.value
    elif isinstance(node, ast.Raise):
        if node.exc is not None:
            yield node.exc
        if node.cause is not None:
            yield node.cause


def _walk_calls(
    node: ast.AST, env: Env, ctx: TransferContext
) -> Iterable[ast.Call]:
    if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    if isinstance(node, ast.NamedExpr):
        yield from _walk_calls(node.value, env, ctx)
        eval_expr(node, env, ctx)
        return
    if isinstance(node, ast.Call):
        for child in ast.iter_child_nodes(node):
            yield from _walk_calls(child, env, ctx)
        yield node
        return
    for child in ast.iter_child_nodes(node):
        yield from _walk_calls(child, env, ctx)


def _condition_matches(spec: SinkSpec, call: ast.Call, ctx: TransferContext) -> bool:
    if spec.condition == "shell_or_string":
        shell = any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in call.keywords
        )
        return shell or not call.args or not isinstance(
            call.args[0], (ast.List, ast.Tuple)
        )
    if spec.condition == "unsafe_loader":
        for keyword in call.keywords:
            if keyword.arg != "Loader":
                continue
            loader_name = _node_name(keyword.value)
            if loader_name:
                canonical = ctx.resolve(loader_name)
                if canonical.rsplit(".", 1)[-1] in {
                    "SafeLoader",
                    "CSafeLoader",
                }:
                    return False
        return True
    return True


def _selected_arguments(spec: SinkSpec, call: ast.Call) -> Sequence[ast.expr]:
    if spec.arg == "any":
        return _call_arguments(call)
    if spec.arg < len(call.args):
        return (call.args[spec.arg],)
    return ()


def collect_findings(cfg, entry_envs, ctx: TransferContext) -> List[RawFinding]:
    """Replay solved block states once and collect deterministic sink findings."""
    findings: Dict[Tuple[str, int, int], RawFinding] = {}
    for block_id in sorted(cfg.blocks):
        env = dict(entry_envs.get(block_id, {}))
        for node in cfg.blocks[block_id].nodes:
            for call in _walk_calls(node.ast, env, ctx):
                dotted = _node_name(call.func)
                if not dotted:
                    continue
                spec = ctx.specs.match_sink(dotted, ctx)
                if spec is None or not _condition_matches(spec, call, ctx):
                    continue
                taint = CLEAN
                for argument in _selected_arguments(spec, call):
                    taint = join(taint, eval_expr(argument, env, ctx))
                hits = tuple(
                    item
                    for item in is_hit(taint, spec.kind)
                    if not item.label.startswith("PARAM:")
                )
                if not hits:
                    continue
                line = getattr(call, "lineno", 0)
                col = getattr(call, "col_offset", 0)
                for item in hits:
                    key = (spec.id, line, col)
                    trace = item.trace + (
                        Hop(line, dotted, "sink", col + 1),
                    )
                    previous = findings.get(key)
                    if previous is None:
                        findings[key] = RawFinding(
                            spec.id, spec, call, (item,), trace
                        )
                    else:
                        matched_index = next(
                            (
                                index
                                for index, previous_item in enumerate(previous.hits)
                                if previous_item == item
                            ),
                            None,
                        )
                        updated_hits = list(previous.hits)
                        if matched_index is None:
                            updated_hits.append(item)
                        elif _trace_key(item.trace) < _trace_key(
                            updated_hits[matched_index].trace
                        ):
                            updated_hits[matched_index] = item
                        if _trace_key(trace) < _trace_key(previous.trace):
                            selected_trace = trace
                        else:
                            selected_trace = previous.trace
                        findings[key] = RawFinding(
                            previous.rule_id,
                            previous.spec,
                            previous.node,
                            tuple(updated_hits),
                            selected_trace,
                        )
            transfer_node(node, env, ctx)
    return sorted(
        findings.values(),
        key=lambda finding: (
            getattr(finding.node, "lineno", 0),
            getattr(finding.node, "col_offset", 0),
            finding.rule_id,
            min(item.origin.line for item in finding.hits),
        ),
    )


def _trace_key(
    trace: Tuple[Hop, ...],
) -> Tuple[int, Tuple[Tuple[int, int, str, str], ...]]:
    return (
        len(trace),
        tuple((hop.line, hop.col, hop.var, hop.note) for hop in trace),
    )
