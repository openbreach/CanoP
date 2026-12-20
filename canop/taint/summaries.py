"""In-file interprocedural summaries for the Python taint engine."""

import ast
import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple, Union

from .cfg import CFGBuilder
from .lattice import CLEAN, Hop, Item, Origin, Taint, is_hit, join, neutralize
from .python_models import ImportMap, init_handler_env
from .solver import AnalysisBudgetExceeded, Solver
from .specs import TaintSpecs
from .transfer import (
    TransferContext,
    _condition_matches,
    _node_name,
    _selected_arguments,
    _walk_calls,
    eval_expr,
    map_summary_arguments,
    transfer_node,
)

logger = logging.getLogger("canop.taint.summaries")
_MAX_SCC_ROUNDS = 5
_MAX_SUMMARY_HOPS = 3


@dataclass(frozen=True)
class SinkHit:
    kind: str
    rule_id: str
    name: str
    line: int
    col: int
    neutralized_so_far: FrozenSet[str] = frozenset()
    path: Tuple[Hop, ...] = ()


@dataclass
class FuncSummary:
    qualname: str
    params: List[str]
    has_varargs: bool
    param_to_return: Dict[int, FrozenSet[str]]
    intrinsic_return: Taint
    param_to_sink: Dict[int, List[SinkHit]]
    positional_count: int = 0
    varargs_index: Optional[int] = None
    kwargs_index: Optional[int] = None
    conservative: bool = False

    def to_json(self) -> str:
        payload = {
            "qualname": self.qualname,
            "params": list(self.params),
            "has_varargs": self.has_varargs,
            "positional_count": self.positional_count,
            "varargs_index": self.varargs_index,
            "kwargs_index": self.kwargs_index,
            "conservative": self.conservative,
            "param_to_return": {
                str(index): sorted(kinds)
                for index, kinds in sorted(self.param_to_return.items())
            },
            "intrinsic_return": [
                _item_to_dict(item)
                for item in sorted(self.intrinsic_return, key=_item_key)
            ],
            "param_to_sink": {
                str(index): [
                    _sink_hit_to_dict(hit)
                    for hit in sorted(hits, key=_sink_hit_key)
                ]
                for index, hits in sorted(self.param_to_sink.items())
            },
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(
        cls, value: Union[str, Mapping[str, object]]
    ) -> "FuncSummary":
        raw = json.loads(value) if isinstance(value, str) else value
        if not isinstance(raw, Mapping):
            raise ValueError("function summary JSON must contain an object")
        payload: Mapping[str, Any] = raw
        try:
            return cls(
                qualname=payload["qualname"],
                params=list(payload["params"]),
                has_varargs=payload["has_varargs"],
                param_to_return={
                    int(index): frozenset(kinds)
                    for index, kinds in payload["param_to_return"].items()
                },
                intrinsic_return=frozenset(
                    _item_from_dict(item)
                    for item in payload["intrinsic_return"]
                ),
                param_to_sink={
                    int(index): [
                        _sink_hit_from_dict(hit) for hit in hits
                    ]
                    for index, hits in payload["param_to_sink"].items()
                },
                positional_count=payload.get("positional_count", 0),
                varargs_index=payload.get("varargs_index"),
                kwargs_index=payload.get("kwargs_index"),
                conservative=payload.get("conservative", False),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid function summary JSON: {exc}") from exc


def _hop_to_dict(hop: Hop) -> dict:
    return {
        "line": hop.line,
        "var": hop.var,
        "note": hop.note,
        "col": hop.col,
    }


def _hop_from_dict(value: Mapping[str, Any]) -> Hop:
    return Hop(
        int(value["line"]),
        str(value["var"]),
        str(value["note"]),
        int(value.get("col", 0)),
    )


def _item_to_dict(item: Item) -> dict:
    return {
        "label": item.label,
        "origin": {
            "label": item.origin.label,
            "kind": item.origin.kind,
            "line": item.origin.line,
            "col": item.origin.col,
        },
        "neutralized": sorted(item.neutralized),
        "trace": [_hop_to_dict(hop) for hop in item.trace],
        "unknown_guard": item.unknown_guard,
    }


def _item_from_dict(value: Mapping[str, Any]) -> Item:
    origin = value["origin"]
    if not isinstance(origin, Mapping):
        raise ValueError("summary item origin must be an object")
    return Item(
        str(value["label"]),
        Origin(
            str(origin["label"]),
            str(origin["kind"]),
            int(origin["line"]),
            int(origin["col"]),
        ),
        frozenset(value["neutralized"]),
        tuple(_hop_from_dict(hop) for hop in value["trace"]),
        bool(value.get("unknown_guard", False)),
    )


def _sink_hit_to_dict(hit: SinkHit) -> dict:
    return {
        "kind": hit.kind,
        "rule_id": hit.rule_id,
        "name": hit.name,
        "line": hit.line,
        "col": hit.col,
        "neutralized_so_far": sorted(hit.neutralized_so_far),
        "path": [_hop_to_dict(hop) for hop in hit.path],
    }


def _sink_hit_from_dict(value: Mapping[str, Any]) -> SinkHit:
    return SinkHit(
        str(value["kind"]),
        str(value["rule_id"]),
        str(value["name"]),
        int(value["line"]),
        int(value["col"]),
        frozenset(value["neutralized_so_far"]),
        tuple(_hop_from_dict(hop) for hop in value["path"]),
    )


def _item_key(item: Item) -> tuple:
    return (
        item.label,
        item.origin.label,
        item.origin.kind,
        item.origin.line,
        item.origin.col,
        tuple(sorted(item.neutralized)),
    )


def _sink_hit_key(hit: SinkHit) -> tuple:
    return (
        hit.kind,
        hit.rule_id,
        hit.line,
        hit.col,
        hit.name,
        tuple(sorted(hit.neutralized_so_far)),
        tuple((hop.line, hop.col, hop.var, hop.note) for hop in hit.path),
    )


@dataclass(frozen=True)
class _Function:
    node: Union[ast.FunctionDef, ast.AsyncFunctionDef]
    qualname: str
    class_qualname: str


class SummaryIndex:
    """Resolved function summaries for one module."""

    def __init__(
        self,
        module: ast.Module,
        functions: Dict[str, _Function],
        summaries: Dict[str, FuncSummary],
        base_context: TransferContext,
        qualnames_by_node: Dict[int, str],
    ) -> None:
        self.module = module
        self.functions = functions
        self.summaries = summaries
        self.base_context = base_context
        self._qualnames_by_node = qualnames_by_node

    def qualname_for(self, node: ast.AST) -> str:
        return self._qualnames_by_node[id(node)]

    def resolve_call(self, call: ast.Call, caller: str = "") -> Optional[FuncSummary]:
        dotted = _node_name(call.func)
        if not dotted:
            return None
        root, separator, suffix = dotted.partition(".")
        if root in {"self", "cls"} and separator:
            function = self.functions.get(caller)
            if function is not None and function.class_qualname:
                target = function.class_qualname + "." + suffix
                return self.summaries.get(target)
        if dotted in self.summaries:
            return self.summaries[dotted]
        if separator:
            return None

        parts = caller.split(".") if caller else []
        candidates = [
            ".".join((*parts[:depth], dotted))
            for depth in range(len(parts), 0, -1)
        ]
        candidates.append(dotted)
        for candidate in candidates:
            summary = self.summaries.get(candidate)
            if summary is not None:
                return summary
        return None

    def resolver_for(self, caller: str):
        return lambda call: self.resolve_call(call, caller)


def build_function_summaries(
    module: ast.Module,
    specs: TaintSpecs,
    import_map: Optional[ImportMap] = None,
    taint_mode: str = "balanced",
) -> SummaryIndex:
    """Build bounded, deterministic summaries for all local functions."""
    functions, qualnames_by_node = _collect_functions(module)
    base_context = TransferContext.from_module(
        module,
        specs=specs,
        import_map=import_map,
        taint_mode=taint_mode,
    )
    graph = {
        name: {
            summary_name
            for call in _function_calls(function.node)
            if (summary_name := _resolve_function_name(call, name, functions))
            is not None
        }
        for name, function in functions.items()
    }
    summaries = {
        name: _empty_summary(function) for name, function in functions.items()
    }
    index = SummaryIndex(
        module, functions, summaries, base_context, qualnames_by_node
    )
    prepared: Dict[str, Any] = {}
    deadlines = {}
    failed = set()
    for component in _strongly_connected_components(graph):
        converged = False
        for _ in range(_MAX_SCC_ROUNDS):
            updated = {}
            for name in sorted(component):
                if name in failed:
                    updated[name] = _conservative_summary(functions[name])
                    continue
                if name not in deadlines:
                    deadlines[name] = time.monotonic() + 2.0
                deadline = deadlines[name]
                try:
                    updated[name] = _summarize_function(
                        module,
                        functions[name],
                        index,
                        base_context,
                        prepared,
                        deadline,
                    )
                except Exception as exc:
                    failed.add(name)
                    logger.warning(
                        "summary_skipped %s: %s",
                        name,
                        exc,
                    )
                    updated[name] = _conservative_summary(functions[name])
            if all(updated[name] == summaries[name] for name in component):
                summaries.update(updated)
                converged = True
                break
            summaries.update(updated)
        if not converged:
            for name in component:
                summaries[name] = _conservative_summary(functions[name])
    return index


def _collect_functions(
    module: ast.Module,
) -> tuple[Dict[str, _Function], Dict[int, str]]:
    parents = _function_parent_map(module)
    functions: Dict[str, _Function] = {}
    qualnames_by_node = {}
    nodes = sorted(
        (
            node
            for node in ast.walk(module)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ),
        key=lambda node: (
            getattr(node, "lineno", 0),
            getattr(node, "col_offset", 0),
            node.name,
        ),
    )
    for node in nodes:
        qualname = _function_qualname(node, parents)
        qualnames_by_node[id(node)] = qualname
        class_qualname = ""
        parent = parents.get(node)
        while parent is not None:
            if isinstance(parent, ast.ClassDef):
                class_parts = []
                class_parent: Optional[ast.AST] = parent
                while class_parent is not None:
                    if isinstance(
                        class_parent,
                        (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
                    ):
                        class_parts.append(class_parent.name)
                    class_parent = parents.get(class_parent)
                class_qualname = ".".join(reversed(class_parts))
                break
            parent = parents.get(parent)
        functions[qualname] = _Function(node, qualname, class_qualname)
    return functions, qualnames_by_node


def _function_parent_map(module: ast.Module) -> Dict[ast.AST, ast.AST]:
    parents = {}
    for parent in ast.walk(module):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    return parents


def _function_qualname(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    parents: Mapping[ast.AST, ast.AST],
) -> str:
    enclosing = []
    parent = parents.get(node)
    while parent is not None:
        if isinstance(
            parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            enclosing.append(parent.name)
        parent = parents.get(parent)
    return ".".join((*reversed(enclosing), node.name))


def _function_calls(
    function: Union[ast.FunctionDef, ast.AsyncFunctionDef],
) -> List[ast.Call]:
    calls = []

    def visit(node: ast.AST) -> None:
        if node is not function and isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            return
        if isinstance(node, ast.Call):
            calls.append(node)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for statement in function.body:
        visit(statement)
    return sorted(
        calls,
        key=lambda call: (
            getattr(call, "lineno", 0),
            getattr(call, "col_offset", 0),
            _node_name(call.func),
        ),
    )


def _resolve_function_name(
    call: ast.Call, caller: str, functions: Mapping[str, _Function]
) -> Optional[str]:
    dotted = _node_name(call.func)
    if not dotted:
        return None
    root, separator, suffix = dotted.partition(".")
    function = functions.get(caller)
    if root in {"self", "cls"} and separator and function:
        target = f"{function.class_qualname}.{suffix}"
        return target if target in functions else None
    if dotted in functions:
        return dotted
    if separator:
        return None
    parts = caller.split(".")
    for depth in range(len(parts), 0, -1):
        candidate = ".".join((*parts[:depth], dotted))
        if candidate in functions:
            return candidate
    return dotted if dotted in functions else None


def _strongly_connected_components(graph: Mapping[str, set]) -> List[List[str]]:
    index = 0
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    stack: List[str] = []
    on_stack = set()
    components: List[List[str]] = []
    for root in sorted(graph):
        if root in indices:
            continue
        indices[root] = lowlink[root] = index
        index += 1
        stack.append(root)
        on_stack.add(root)
        frames = [(root, iter(sorted(graph[root])))]
        while frames:
            node, children = frames[-1]
            try:
                child = next(children)
            except StopIteration:
                frames.pop()
                if frames:
                    parent = frames[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[node])
                if lowlink[node] == indices[node]:
                    component = []
                    while True:
                        member = stack.pop()
                        on_stack.remove(member)
                        component.append(member)
                        if member == node:
                            break
                    components.append(sorted(component))
                continue
            if child not in indices:
                indices[child] = lowlink[child] = index
                index += 1
                stack.append(child)
                on_stack.add(child)
                frames.append((child, iter(sorted(graph.get(child, ())))))
            elif child in on_stack:
                lowlink[node] = min(lowlink[node], indices[child])
    return components


def _parameter_layout(
    function: Union[ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda],
):
    args = function.args
    positional = [*args.posonlyargs, *args.args]
    params = [argument.arg for argument in positional]
    varargs_index = None
    if args.vararg is not None:
        varargs_index = len(params)
        params.append(args.vararg.arg)
    params.extend(argument.arg for argument in args.kwonlyargs)
    kwargs_index = None
    if args.kwarg is not None:
        kwargs_index = len(params)
        params.append(args.kwarg.arg)
    return params, len(positional), varargs_index, kwargs_index


def _empty_summary(function: _Function) -> FuncSummary:
    params, positional_count, varargs_index, kwargs_index = _parameter_layout(
        function.node
    )
    return FuncSummary(
        function.qualname,
        params,
        varargs_index is not None,
        {},
        CLEAN,
        {},
        positional_count,
        varargs_index,
        kwargs_index,
    )


def _conservative_summary(function: _Function) -> FuncSummary:
    summary = _empty_summary(function)
    summary.param_to_return = {
        index: frozenset() for index in range(len(summary.params))
    }
    summary.conservative = True
    return summary


def _parameter_index(label: str) -> Optional[int]:
    if not label.startswith("PARAM:"):
        return None
    try:
        return int(label.partition(":")[2])
    except ValueError:
        return None


def _summary_hops(path: Tuple[Hop, ...], extra: Optional[Hop] = None):
    result = list(path)
    if extra is not None:
        result.insert(0, extra)
    count = 0
    bounded = []
    for hop in result:
        if hop.note.startswith("summary"):
            if count >= _MAX_SUMMARY_HOPS:
                continue
            count += 1
        bounded.append(hop)
    return tuple(bounded)


def _summarize_function(
    module: ast.Module,
    function: _Function,
    index: SummaryIndex,
    base_context: TransferContext,
    prepared,
    deadline: float,
) -> FuncSummary:
    node = function.node
    summary = _empty_summary(function)
    cached = prepared.get(function.qualname)
    if cached is None:
        context = TransferContext.from_module(
            module, node, base_context=base_context
        )
        context.summary_resolver = index.resolver_for(function.qualname)
        symbolic_env = {}
        for parameter_index, name in enumerate(summary.params):
            line = getattr(node, "lineno", 1)
            origin = Origin(f"PARAM:{parameter_index}", "param", line, 0)
            symbolic_env[name] = frozenset(
                {
                    Item(
                        f"PARAM:{parameter_index}",
                        origin,
                        frozenset(),
                    )
                }
            )
        for name, taint in init_handler_env(node, module).items():
            symbolic_env[name] = join(symbolic_env.get(name, CLEAN), taint)

        cfg = CFGBuilder().build(node)
        cached = (context, cfg, symbolic_env)
        prepared[function.qualname] = cached
    context, cfg, symbolic_env = cached
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AnalysisBudgetExceeded("summary exceeded the 2-second function limit")
    entry_envs = Solver(
        cfg,
        lambda cfg_node, env: transfer_node(cfg_node, env, context),
        init_env=symbolic_env,
        deadline_s=remaining,
    ).solve()

    return_values: List[Taint] = []
    sink_hits: Dict[int, set] = {}
    for block_id in sorted(cfg.blocks):
        env = dict(entry_envs.get(block_id, {}))
        for cfg_node in cfg.blocks[block_id].nodes:
            for call in _walk_calls(cfg_node.ast, env, context):
                _record_direct_sink_hits(call, env, context, sink_hits)
                _record_summary_sink_hits(
                    call, env, context, sink_hits
                )
            if isinstance(cfg_node.ast, ast.Return) and cfg_node.ast.value:
                return_values.append(eval_expr(cfg_node.ast.value, env, context))
            transfer_node(cfg_node, env, context)

    combined_return = CLEAN
    for value in return_values:
        combined_return = join(combined_return, value)
    neutralized_by_parameter: Dict[int, FrozenSet[str]] = {}
    parameter_items: Dict[int, List[Item]] = {}
    intrinsic: Set[Item] = set()
    for item in combined_return:
        maybe_param_index = _parameter_index(item.label)
        if maybe_param_index is None:
            intrinsic.add(item)
        else:
            parameter_items.setdefault(maybe_param_index, []).append(item)
    for parameter_index, items in parameter_items.items():
        kinds = set(items[0].neutralized)
        for item in items[1:]:
            kinds.intersection_update(item.neutralized)
        neutralized_by_parameter[parameter_index] = frozenset(kinds)
    summary.param_to_return = neutralized_by_parameter
    summary.intrinsic_return = frozenset(intrinsic)
    summary.param_to_sink = {
        parameter_index: sorted(hits, key=_sink_hit_key)[:8]
        for parameter_index, hits in sorted(sink_hits.items())
        if hits
    }
    if time.monotonic() > deadline:
        raise AnalysisBudgetExceeded("summary exceeded the 2-second function limit")
    return summary


def _record_direct_sink_hits(call, env, context, sink_hits) -> None:
    dotted = _node_name(call.func)
    if not dotted:
        return
    spec = context.specs.match_sink(dotted, context)
    if spec is None or not _condition_matches(spec, call, context):
        return
    for argument in _selected_arguments(spec, call):
        taint = eval_expr(argument, env, context)
        for item in is_hit(taint, spec.kind):
            parameter_index = _parameter_index(item.label)
            if parameter_index is None:
                continue
            hit = SinkHit(
                spec.kind,
                spec.id,
                context.resolve(dotted),
                getattr(call, "lineno", 0),
                getattr(call, "col_offset", 0),
                item.neutralized,
                item.trace,
            )
            sink_hits.setdefault(parameter_index, set()).add(hit)


def _record_summary_sink_hits(call, env, context, sink_hits) -> None:
    if context.summary_resolver is None:
        return
    callee_summary = context.summary_resolver(call)
    if callee_summary is None:
        return
    mapped = map_summary_arguments(call, callee_summary, env, context)
    call_name = callee_summary.qualname
    call_hop = Hop(
        getattr(call, "lineno", 0),
        call_name,
        f"summary: via {call_name}()",
        getattr(call, "col_offset", 0) + 1,
    )
    for callee_index, hits in callee_summary.param_to_sink.items():
        actual = mapped.get(callee_index, CLEAN)
        for sink_hit in hits:
            for item in is_hit(
                neutralize(actual, sink_hit.neutralized_so_far),
                sink_hit.kind,
            ):
                parameter_index = _parameter_index(item.label)
                if parameter_index is None:
                    continue
                propagated = SinkHit(
                    sink_hit.kind,
                    sink_hit.rule_id,
                    sink_hit.name,
                    sink_hit.line,
                    sink_hit.col,
                    item.neutralized,
                    _summary_hops(sink_hit.path, call_hop),
                )
                sink_hits.setdefault(parameter_index, set()).add(propagated)
