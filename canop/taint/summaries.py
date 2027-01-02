"""In-file interprocedural summaries for the Python taint engine."""

import ast
import json
import logging
import time
from collections import deque
from dataclasses import dataclass, field, replace
from typing import (
    Any,
    Dict,
    FrozenSet,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from .calls import (
    REFERENCE_PREFIX,
    CallResolver,
    concrete,
    is_symbolic,
    make_reference,
    split_mutation,
    strip_receiver,
    substitute,
)
from .cfg import CFG, CFGBuilder, CFGBuildLimitError, Edge
from .external import ProjectFile
from .guards import refine_edge
from .lattice import CLEAN, Env, Hop, Item, Origin, Taint, is_hit, join, join_env, neutralize
from .python_models import ImportMap, init_handler_env
from .solver import AnalysisBudgetExceeded, Solver
from .specs import TaintSpecs
from .symbols import Function, FunctionNode, SymbolTable, annotated_classes, class_body
from .transfer import (
    MUTATION_PREFIX,
    TransferContext,
    _path_root,
    _read_path,
    eval_expr,
    match_call_sink,
    sink_items,
    transfer_node,
    walk_calls,
)

logger = logging.getLogger("canop.taint.summaries")
_MAX_UPDATES = 12
_MAX_SUMMARY_HOPS = 3
_MAX_FUNCTION_SECONDS = 2.0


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
    # Inputs read from the receiver or an enclosing function, numbered after params.
    slots: List[str] = field(default_factory=list)
    # Taint written outside the function, expressed in terms of its inputs.
    effects: Dict[str, Taint] = field(default_factory=dict)
    return_references: Taint = CLEAN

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
                str(index): sorted(kinds) for index, kinds in sorted(self.param_to_return.items())
            },
            "intrinsic_return": [
                _item_to_dict(item) for item in sorted(self.intrinsic_return, key=_item_key)
            ],
            "param_to_sink": {
                str(index): [_sink_hit_to_dict(hit) for hit in sorted(hits, key=_sink_hit_key)]
                for index, hits in sorted(self.param_to_sink.items())
            },
            "slots": list(self.slots),
            "effects": {
                name: [_item_to_dict(item) for item in sorted(taint, key=_item_key)]
                for name, taint in sorted(self.effects.items())
            },
            "return_references": [
                _item_to_dict(item) for item in sorted(self.return_references, key=_item_key)
            ],
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, value: Union[str, Mapping[str, object]]) -> "FuncSummary":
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
                    _item_from_dict(item) for item in payload["intrinsic_return"]
                ),
                param_to_sink={
                    int(index): [_sink_hit_from_dict(hit) for hit in hits]
                    for index, hits in payload["param_to_sink"].items()
                },
                positional_count=payload.get("positional_count", 0),
                varargs_index=payload.get("varargs_index"),
                kwargs_index=payload.get("kwargs_index"),
                conservative=payload.get("conservative", False),
                slots=list(payload.get("slots", [])),
                effects={
                    name: frozenset(_item_from_dict(item) for item in items)
                    for name, items in payload.get("effects", {}).items()
                },
                return_references=frozenset(
                    _item_from_dict(item) for item in payload.get("return_references", [])
                ),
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


@dataclass
class Scope:
    """A unit of code the engine reports findings for."""

    name: str
    body: Union[FunctionNode, List[ast.stmt]]
    context: TransferContext
    initial_env: Env
    line: int


class Skipped(NamedTuple):
    """Code that could not be analyzed, or only in a simplified way."""

    name: str
    reason: str


def skipped_code(name: str, error: Exception) -> Skipped:
    if isinstance(error, (AnalysisBudgetExceeded, CFGBuildLimitError, RecursionError)):
        return Skipped(name, "too large or complex to check fully")
    return Skipped(name, str(error))


@dataclass
class _Prepared:
    context: TransferContext
    cfg: CFG
    parameters: Env


class SummaryIndex:
    """Function summaries and shared state for one module."""

    def __init__(
        self,
        module: ast.Module,
        specs: TaintSpecs,
        import_map: Optional[ImportMap],
        taint_mode: str,
        project: Optional[ProjectFile] = None,
    ) -> None:
        self.module = module
        self.table = SymbolTable(module)
        self.functions = self.table.functions
        self.resolver = CallResolver(self.table, project)
        self.summaries: Dict[str, FuncSummary] = {}
        self.skipped: Dict[int, Skipped] = {}  # By line.
        self.base_context = TransferContext.from_module(
            module, specs=specs, import_map=import_map, taint_mode=taint_mode
        )
        self.base_context.calls = self.resolver
        self._prepared: Dict[str, _Prepared] = {}
        self._contexts: Dict[str, TransferContext] = {}
        self._spent: Dict[str, float] = {}
        self._updates: Dict[str, int] = {}
        self._queue: deque[str] = deque()
        self._queued: Set[str] = set()
        self._readers: Dict[str, Set[str]] = {}
        self.resolver.on_parameter_change = self._enqueue

    def build(self) -> "SummaryIndex":
        for name, function in self.functions.items():
            for used in function.names | function.attributes:
                self._readers.setdefault(used, set()).add(name)
        class_scopes = [f"class:{name}" for name in self.table.classes]
        order = [name for component in self._components() for name in component]
        for name in ("", *class_scopes, *order):
            self._enqueue(name)
        while self._queue:
            name = self._queue.popleft()
            self._queued.remove(name)
            if name in self.functions:
                self._update_function(name)
            else:
                self._update_module_scope(name)
        self._close_class_state()
        return self

    def scopes(self) -> List[Scope]:
        """Return every function, class body, and the module body to report on."""
        result = []
        for function in sorted(
            self.table.function_by_node.values(),
            key=lambda item: (item.node.lineno, item.node.col_offset, item.qualname),
        ):
            result.append(
                Scope(
                    function.qualname,
                    function.node,
                    self._function_context(function),
                    self._entry_env(function),
                    function.node.lineno,
                )
            )
        for name in self.table.classes:
            body = self._statements(f"class:{name}")
            if body:
                context = self._module_context(f"class:{name}")
                env = dict(self.resolver.globals)
                result.append(Scope(f"class {name}", body, context, env, body[0].lineno))
        context = self._module_context("")
        result.append(Scope("top-level code", self._statements(""), context, {}, 1))
        return result

    def _components(self) -> List[List[str]]:
        """Order functions so that helpers usually come before their callers."""
        by_name: Dict[str, List[str]] = {}
        for qualname, function in self.functions.items():
            by_name.setdefault(function.node.name, []).append(qualname)
        for name, info in self.table.classes.items():
            constructor = self.table.method(name, "__init__")
            if constructor:
                by_name.setdefault(info.node.name, []).append(constructor)
        graph = {
            qualname: {
                callee
                for used in function.names | function.attributes
                for callee in by_name.get(used, ())
            }
            for qualname, function in self.functions.items()
        }
        return _strongly_connected_components(graph)

    def _enqueue(self, name: str) -> None:
        if name not in self._queued:
            self._queued.add(name)
            self._queue.append(name)

    def _enqueue_readers(self, name: str) -> None:
        for reader in sorted(self._readers.get(name, ())):
            self._enqueue(reader)

    # Scope setup

    def _function_context(self, function: Function) -> TransferContext:
        context = self._contexts.get(function.qualname)
        if context is None or context.scope is not function.node:
            context = TransferContext.from_module(
                self.module, function.node, base_context=self.base_context
            )
            context.calls = self.resolver
            context.scope_name = function.qualname
            self._contexts[function.qualname] = context
        return replace(context, symbolic_params={})

    def _module_context(self, name: str) -> TransferContext:
        context = TransferContext.from_module(self.module, base_context=self.base_context)
        context.calls = self.resolver
        info = self.table.classes.get(name.partition(":")[2])
        context.scope_name = info.encloser if info is not None else ""
        return context

    def _statements(self, name: str) -> List[ast.stmt]:
        if name:
            return class_body(self.table.classes[name.partition(":")[2]].node)
        # Class and function definitions are analyzed as their own scopes.
        return [
            statement
            for statement in self.module.body
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]

    def _reference_env(self, function: Function) -> Env:
        """Return the known types of a function's parameters and receiver."""
        env: Env = {}
        arguments = function.node.args
        for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs):
            classes = annotated_classes(argument.annotation, self.table, function.encloser)
            if classes:
                env[REFERENCE_PREFIX + argument.arg] = frozenset(
                    make_reference("instance", name) for name in classes
                )
        passed = self.resolver.parameter_references.get(function.qualname, {})
        for name, references in passed.items():
            key = REFERENCE_PREFIX + name
            env[key] = join(env.get(key, CLEAN), references)
        if function.receiver:
            kind = "class" if function.kind == "classmethod" else "self"
            env[REFERENCE_PREFIX + function.receiver] = frozenset(
                {make_reference(kind, function.owner)}
            )
            for key, value in self.resolver.state(function.owner).items():
                if key.startswith(REFERENCE_PREFIX):
                    name = key.removeprefix(REFERENCE_PREFIX)
                    env[f"{REFERENCE_PREFIX}{function.receiver}.{name}"] = value
        return env

    def _entry_env(self, function: Function) -> Env:
        """Return the known taint when a function starts, for reporting findings."""
        env = join_env(self.resolver.shared_env(function), self._reference_env(function))
        if function.receiver:
            for key, value in self.resolver.state(function.owner).items():
                if not key.startswith(REFERENCE_PREFIX):
                    env[f"{function.receiver}.{key}"] = value
        for name, taint in self._handler_env(function).items():
            env[name] = join(env.get(name, CLEAN), taint)
        return join_env(env, self._default_env(function))

    def _handler_env(self, function: Function) -> Env:
        """Return request data passed to a handler. The framework provides ``self``."""
        env = init_handler_env(function.node, self.module)
        env.pop(function.receiver, None)
        return env

    def _default_env(self, function: Function) -> Env:
        arguments = function.node.args
        positional = [*arguments.posonlyargs, *arguments.args]
        pairs: List[Tuple[ast.arg, Optional[ast.expr]]] = list(
            zip(positional[len(positional) - len(arguments.defaults) :], arguments.defaults)
        )
        pairs.extend(zip(arguments.kwonlyargs, arguments.kw_defaults))
        env: Env = {}
        for argument, default in pairs:
            if default is None or isinstance(default, ast.Constant):
                continue
            taint = eval_expr(default, dict(self.resolver.globals), self._module_context(""))
            if taint:
                env[argument.arg] = taint
        return env

    # Module and class bodies

    def _update_module_scope(self, name: str) -> None:
        if not self._count_update(name):
            return
        try:
            context = self._module_context(name)
            cfg = CFGBuilder().build(self._statements(name))
            initial = dict(self.resolver.globals) if name else {}
            env = _exit_env(cfg, _solve(cfg, context, initial, _MAX_FUNCTION_SECONDS))
        except Exception as exc:
            logger.warning("summary_skipped %s: %s", name or "module", exc)
            line = self._statements(name)[0].lineno if name else 1
            title = name.replace(":", " ") or "top-level code"
            self.skipped.setdefault(line, skipped_code(title, exc))
            return
        self.resolver.callers.setdefault("", set())
        if not name:
            self._merge_globals(
                {
                    key: value
                    for key, value in env.items()
                    if _path_root(key.removeprefix(REFERENCE_PREFIX)) in self.table.module_names
                }
            )
            return
        class_name = name.partition(":")[2]
        bound = {
            item.id
            for statement in self._statements(name)
            for item in ast.walk(statement)
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)
        }
        self._merge_class_state(
            class_name,
            {
                key: value
                for key, value in env.items()
                if _path_root(key.removeprefix(REFERENCE_PREFIX)) in bound
            },
        )

    def _merge_globals(self, values: Env) -> None:
        for key, value in values.items():
            previous = self.resolver.globals.get(key, CLEAN)
            merged = join(previous, concrete(value))
            if merged != previous:
                self.resolver.globals[key] = merged
                self._enqueue_readers(_path_root(key.removeprefix(REFERENCE_PREFIX)))

    def _merge_class_state(self, class_name: str, values: Env) -> None:
        state = self.resolver.class_state.setdefault(class_name, {})
        for key, value in values.items():
            previous = state.get(key, CLEAN)
            merged = join(previous, concrete(value))
            if merged != previous:
                state[key] = merged
                self._enqueue_readers(_path_root(key.removeprefix(REFERENCE_PREFIX)))

    def _close_class_state(self) -> None:
        """Copy state between fields, as in ``self.command = self.raw``."""
        for _ in range(_MAX_UPDATES):
            changed = False
            for function in self.functions.values():
                summary = self.summaries.get(function.qualname)
                if not function.receiver or summary is None:
                    continue
                state = self.resolver.state(function.owner)
                mapped = {
                    index: state.get(slot.partition(":")[2], CLEAN)
                    for index, slot in enumerate(summary.slots, len(summary.params))
                    if slot.startswith("self:")
                }
                own = self.resolver.class_state.setdefault(function.owner, {})
                for effect, taint in summary.effects.items():
                    kind, _, name = effect.partition(":")
                    if kind != "self":
                        continue
                    merged = join(own.get(name, CLEAN), substitute(taint, mapped))
                    if merged != own.get(name, CLEAN):
                        own[name] = merged
                        changed = True
            if not changed:
                return

    # Functions

    def _count_update(self, name: str) -> bool:
        self._updates[name] = self._updates.get(name, 0) + 1
        return self._updates[name] <= _MAX_UPDATES

    def _update_function(self, name: str) -> None:
        function = self.functions[name]
        previous = self.summaries.get(name)
        if previous is not None and previous.conservative:
            return
        if self._count_update(name):
            started = time.process_time()
            remaining = _MAX_FUNCTION_SECONDS - self._spent.get(name, 0.0)
            try:
                if remaining <= 0:
                    raise AnalysisBudgetExceeded("summary exceeded the 2-second function limit")
                summary = self._summarize(function, remaining)
            except Exception as exc:
                logger.warning("summary_skipped %s: %s", name, exc)
                self.skipped.setdefault(function.node.lineno, skipped_code(name, exc))
                summary = _conservative_summary(function)
            self._spent[name] = self._spent.get(name, 0.0) + time.process_time() - started
        else:
            summary = _conservative_summary(function)
        if summary == previous:
            return
        self.summaries[name] = summary
        self.resolver.summaries[name] = summary
        for caller in sorted(self.resolver.callers.get(name, ())):
            self._enqueue(caller)
        if "" in self.resolver.callers.get(name, ()):
            for class_name in self.table.classes:
                self._enqueue(f"class:{class_name}")

    def _prepare(self, function: Function, summary: FuncSummary) -> _Prepared:
        prepared = self._prepared.get(function.qualname)
        if prepared is not None:
            return prepared
        context = self._function_context(function)
        env: Env = {}
        line = function.node.lineno
        for index, name in enumerate(summary.params):
            # A receiver is tracked through its fields instead of as a whole.
            if name == function.receiver and index == 0:
                continue
            env[name] = _symbolic(index, line)
            context.symbolic_params[name] = f"PARAM:{index}"
        for index, slot in enumerate(summary.slots, len(summary.params)):
            kind, _, name = slot.partition(":")
            path = f"{function.receiver}.{name}" if kind == "self" else name
            env[path] = _symbolic(index, line)
        for name, taint in self._handler_env(function).items():
            env[name] = join(env.get(name, CLEAN), taint)
        prepared = _Prepared(context, CFGBuilder().build(function.node), env)
        self._prepared[function.qualname] = prepared
        return prepared

    def _summarize(self, function: Function, seconds: float) -> FuncSummary:
        summary = _empty_summary(function)
        prepared = self._prepare(function, summary)
        context, cfg = prepared.context, prepared.cfg
        shared = self.resolver.shared_env(function)
        references = self._reference_env(function)
        initial = {
            **{
                key: value
                for key, value in shared.items()
                if key.startswith(REFERENCE_PREFIX) or _path_root(key) in function.global_names
            },
            **references,
            **prepared.parameters,
        }
        entry_envs = _solve(cfg, context, initial, seconds)

        returned = CLEAN
        return_references = CLEAN
        sink_hits: Dict[int, Set[SinkHit]] = {}
        for block_id in sorted(cfg.blocks):
            env = dict(entry_envs.get(block_id, {}))
            for cfg_node in cfg.blocks[block_id].nodes:
                statement = cfg_node.ast
                for call, call_env in walk_calls(statement, dict(env), context):
                    _record_direct_sink_hits(call, call_env, context, sink_hits)
                    _record_summary_sink_hits(call, call_env, context, self.resolver, sink_hits)
                if cfg_node.kind == "stmt":
                    for value in _returned_values(statement):
                        scratch = dict(env)
                        returned = join(returned, eval_expr(value, scratch, context))
                        return_references = join(
                            return_references,
                            self.resolver.references(value, scratch, context),
                        )
                transfer_node(cfg_node, env, context)

        _store_returns(summary, returned)
        summary.return_references = frozenset(map(strip_receiver, return_references))
        summary.param_to_sink = {
            index: sorted(hits, key=_sink_hit_key)[:8] for index, hits in sorted(sink_hits.items())
        }
        self._store_effects(function, summary, _exit_env(cfg, entry_envs), initial)
        return summary

    def _store_effects(
        self, function: Function, summary: FuncSummary, env: Env, initial: Env
    ) -> None:
        class_values: Env = {}
        for index, slot in enumerate(summary.slots, len(summary.params)):
            kind, _, name = slot.partition(":")
            path = f"{function.receiver}.{name}" if kind == "self" else name
            value = _read_path(path, env)
            if value != _symbolic(index, function.node.lineno):
                summary.effects[slot] = value
                if kind == "self":
                    class_values[name] = value
        for index, name in enumerate(summary.params):
            for key in sorted(env):
                if (
                    not key.startswith(MUTATION_PREFIX)
                    or _path_root(key.removeprefix(MUTATION_PREFIX)) != name
                ):
                    continue
                summary.effects[f"arg:{index}:{split_mutation(key, name)}"] = env[key]

        global_values: Env = {}
        for key, value in env.items():
            path = key.removeprefix(REFERENCE_PREFIX)
            if path.startswith("\0") or _path_root(path) not in function.global_names:
                continue
            if value and value != initial.get(key):
                global_values[key] = value
                if path == key:
                    summary.effects[f"global:{path}"] = value
        self._merge_globals(global_values)

        if function.receiver:
            prefix = f"{REFERENCE_PREFIX}{function.receiver}."
            for key, value in env.items():
                if key.startswith(prefix):
                    class_values[REFERENCE_PREFIX + key.removeprefix(prefix)] = value
            self._merge_class_state(function.owner, class_values)

        if any(item.encloser == function.qualname for item in self.functions.values()):
            closure = {
                key: known
                for key, value in env.items()
                if not key.startswith(MUTATION_PREFIX) and (known := concrete(value))
            }
            if closure != self.resolver.closures.get(function.qualname):
                self.resolver.closures[function.qualname] = closure
                for item in self.functions.values():
                    if item.encloser and item.qualname.startswith(function.qualname + "."):
                        self._enqueue(item.qualname)


def build_function_summaries(
    module: ast.Module,
    specs: TaintSpecs,
    import_map: Optional[ImportMap] = None,
    taint_mode: str = "balanced",
    project: Optional[ProjectFile] = None,
) -> SummaryIndex:
    """Build bounded, deterministic summaries for all local functions.

    Without ``project``, calls into other files are treated like unknown library calls.
    """
    return SummaryIndex(module, specs, import_map, taint_mode, project).build()


def _solve(cfg: CFG, context: TransferContext, initial: Env, seconds: float) -> Dict[int, Env]:
    return Solver(
        cfg,
        lambda node, env: transfer_node(node, env, context),
        refine_edge=lambda edge, env: (
            refine_edge(edge, env, context) if isinstance(edge, Edge) else env
        ),
        init_env=initial,
        deadline_s=seconds,
    ).solve()


def _exit_env(cfg: CFG, entry_envs: Mapping[int, Env]) -> Env:
    if cfg.exit in entry_envs:
        return entry_envs[cfg.exit]
    # A function that never returns still changes shared state.
    result: Env = {}
    for env in entry_envs.values():
        result = join_env(result, env)
    return result


def _symbolic(index: int, line: int) -> Taint:
    label = f"PARAM:{index}"
    return frozenset({Item(label, Origin(label, "param", line, 0), frozenset())})


def _returned_values(statement: ast.AST) -> Sequence[ast.expr]:
    """Return values passed to the caller by ``return`` and ``yield``."""
    values: List[ast.expr] = []
    if isinstance(statement, ast.Return) and statement.value is not None:
        values.append(statement.value)
    stack: List[ast.AST] = [statement]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, (ast.Yield, ast.YieldFrom)) and node.value is not None:
            values.append(node.value)
        stack.extend(ast.iter_child_nodes(node))
    return values


def _store_returns(summary: FuncSummary, returned: Taint) -> None:
    by_parameter: Dict[int, FrozenSet[str]] = {}
    for item in returned:
        index = _parameter_index(item.label)
        if index is not None:
            by_parameter[index] = by_parameter.get(index, item.neutralized) & item.neutralized
    summary.param_to_return = by_parameter
    summary.intrinsic_return = frozenset(item for item in returned if not is_symbolic(item))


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


def _empty_summary(function: Function) -> FuncSummary:
    params, positional_count, varargs_index, kwargs_index = _parameter_layout(function.node)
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
        slots=[
            *(f"self:{name}" for name in sorted(function.receiver_fields - {"*"})),
            *(f"free:{name}" for name in sorted(function.free_names)),
        ],
    )


def _conservative_summary(function: Function) -> FuncSummary:
    summary = _empty_summary(function)
    count = len(summary.params) + len(summary.slots)
    summary.param_to_return = {index: frozenset() for index in range(count)}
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


def _record_direct_sink_hits(call, env, context, sink_hits) -> None:
    matched = match_call_sink(call, context)
    if matched is None:
        return
    spec, sink_name = matched
    for item in sink_items(spec, call, env, context):
        parameter_index = _parameter_index(item.label)
        if parameter_index is None:
            continue
        hit = SinkHit(
            spec.kind,
            spec.id,
            context.resolve(sink_name),
            getattr(call, "lineno", 0),
            getattr(call, "col_offset", 0),
            item.neutralized,
            item.trace,
        )
        sink_hits.setdefault(parameter_index, set()).add(hit)


def _record_summary_sink_hits(call, env, context, resolver, sink_hits) -> None:
    for applied in resolver.applied(call, dict(env), context):
        name = applied.summary.qualname
        call_hop = Hop(
            getattr(call, "lineno", 0),
            name,
            f"summary: via {name}()",
            getattr(call, "col_offset", 0) + 1,
        )
        for callee_index, hits in applied.summary.param_to_sink.items():
            actual = applied.mapped.get(callee_index, CLEAN)
            for sink_hit in hits:
                for item in is_hit(neutralize(actual, sink_hit.neutralized_so_far), sink_hit.kind):
                    index = _parameter_index(item.label)
                    if index is None:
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
                    sink_hits.setdefault(index, set()).add(propagated)
