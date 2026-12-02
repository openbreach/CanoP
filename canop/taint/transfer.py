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
from .python_models import ImportMap
from .specs import SinkSpec, TaintSpecs


@dataclass
class TransferContext:
    specs: TaintSpecs
    imports: Set[str]
    aliases: Dict[str, str]
    params: Set[str]

    @classmethod
    def from_module(
        cls, module: ast.Module, scope: Optional[ast.AST] = None,
        specs: Optional[TaintSpecs] = None,
        import_map: Optional[ImportMap] = None,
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
        if specs is None:
            specs = TaintSpecs.load(Path(__file__).parents[1] / "rules")
        return cls(specs, set(import_map.imports), dict(import_map.aliases), params)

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
        return env.get(expr.id, CLEAN)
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
        base = expr.value
        result = eval_expr(base, env, ctx)
        if isinstance(expr, ast.Subscript):
            eval_expr(expr.slice, env, ctx)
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
        _bind_target(expr.target, value, env, expr, "named expression")
        return value
    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        return CLEAN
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


def _bind_target(
    target: ast.AST,
    value: Taint,
    env: Env,
    node: ast.AST,
    note: str = "assignment",
) -> None:
    if isinstance(target, ast.Name):
        env[target.id] = _record_hop(value, node, target.id, note)
    elif isinstance(target, (ast.Tuple, ast.List)):
        child_note = "unpack" if note == "assignment" else note
        for child in target.elts:
            _bind_target(child, value, env, node, child_note)
    elif isinstance(target, (ast.Attribute, ast.Subscript)):
        base = target.value
        while isinstance(base, (ast.Attribute, ast.Subscript)):
            base = base.value
        if isinstance(base, ast.Name):
            current = env.get(base.id, CLEAN)
            env[base.id] = join(current, _record_hop(value, node, base.id, note))


def _target_names(target: ast.AST) -> Iterable[str]:
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.Tuple, ast.List)):
        for child in target.elts:
            yield from _target_names(child)


def transfer_node(node, env: Env, ctx: TransferContext) -> Env:
    """Apply one CFG node's transfer function in-place."""
    statement = node.ast
    if isinstance(statement, ast.Assign):
        value = eval_expr(statement.value, env, ctx)
        for target in statement.targets:
            _bind_target(target, value, env, statement)
    elif isinstance(statement, ast.AnnAssign):
        if statement.value is not None:
            _bind_target(
                statement.target, eval_expr(statement.value, env, ctx), env, statement
            )
    elif isinstance(statement, ast.AugAssign):
        value = join(
            _eval_target_value(statement.target, env, ctx),
            eval_expr(statement.value, env, ctx),
        )
        _bind_target(statement.target, value, env, statement, "augmented assignment")
    elif isinstance(statement, ast.Delete):
        for target in statement.targets:
            for name in _target_names(target):
                env[name] = CLEAN
    elif node.kind == "forbind" and isinstance(statement, (ast.For, ast.AsyncFor)):
        value = eval_expr(statement.iter, env, ctx)
        _bind_target(statement.target, value, env, statement, "for iteration")
    elif node.kind == "withenter" and isinstance(statement, ast.withitem):
        value = eval_expr(statement.context_expr, env, ctx)
        if statement.optional_vars is not None:
            _bind_target(statement.optional_vars, value, env, statement, "with entry")
    elif node.kind == "exceptbind" and isinstance(statement, ast.ExceptHandler):
        if statement.name:
            env[statement.name] = CLEAN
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
