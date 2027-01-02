"""Resolve in-file calls and apply function summaries at call sites.

The environment records which functions, classes, and instances a name may hold
under ``REFERENCE_PREFIX`` keys, so references follow the same flow-sensitive
joins as taint. Extra summary inputs ("slots") describe values that a function
reads without receiving them as arguments:

* ``self:<field>`` is a field of the method's receiver.
* ``free:<name>`` is a variable of an enclosing function.
"""

import ast
from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from .external import ProjectFile
from .lattice import CLEAN, Env, Hop, Item, Origin, Taint, extend_trace, join, neutralize
from .symbols import Function, SymbolTable
from .transfer import (
    _TEXT_METHODS,
    MUTATION_PREFIX,
    TransferContext,
    _access_path,
    _clear_descendants,
    _descendant_keys,
    _is_descendant,
    _node_name,
    _path_depth,
    _path_root,
    _read_path,
    _set_field,
    eval_expr,
    map_summary_arguments,
    record_mutation,
)

if TYPE_CHECKING:
    from .summaries import FuncSummary

REFERENCE_PREFIX = "\0ref:"
_TEMPORARY = "\0new"
_MAX_TARGETS = 8
_MAX_SUMMARY_HOPS = 3
_INSTANCE_KINDS = frozenset({"instance", "self"})
# Container methods that return a stored value.
_ELEMENT_METHODS = frozenset({"copy", "get", "items", "pop", "popleft", "setdefault", "values"})
# Calls that run ``callback(*rest)``, keyed by the callback's position.
_DIRECT_INVOKERS = {
    "submit": 0,
    "to_thread": 0,
    "run_sync": 0,
    "call_soon": 0,
    "call_soon_threadsafe": 0,
    "call_later": 1,
    "call_at": 1,
    "run_in_executor": 1,
    "partial": 0,
    "map": 0,
    "filter": 0,
    "reduce": 0,
    "imap": 0,
    "imap_unordered": 0,
}
# Calls that run ``callback(*args, **kwargs)`` from an argument tuple.
_TUPLE_INVOKERS = {
    "Thread": ("target", 1, 3),
    "Process": ("target", 1, 3),
    "Timer": ("function", 1, 2),
    "apply": ("func", 0, 1),
    "apply_async": ("func", 0, 1),
    "start_new_thread": ("function", 0, 1),
}
_KEY_INVOKERS = frozenset({"sorted", "min", "max", "sort"})


@dataclass(frozen=True)
class Target:
    """A function a call may run and how its leading parameters are bound."""

    qualname: str
    receiver: str = ""
    skip: int = 0
    constructs: str = ""


@dataclass(frozen=True)
class Applied:
    target: Target
    summary: "FuncSummary"
    mapped: Dict[int, Taint]


def make_reference(kind: str, name: str, receiver: str = "", offset: int = 0) -> Item:
    return Item(f"REF:{receiver}", Origin(kind, name, offset, 0), frozenset())


def is_symbolic(item: Item) -> bool:
    return item.label.startswith("PARAM:")


def concrete(taint: Taint) -> Taint:
    return frozenset(item for item in taint if not is_symbolic(item))


def summary_hop(taint: Taint, hop: Hop) -> Taint:
    """Add a helper-call step, showing at most three per trace."""
    result: Set[Item] = set()
    for item in taint:
        count = sum(step.note.startswith("summary") for step in item.trace)
        single = frozenset({item})
        result |= single if count >= _MAX_SUMMARY_HOPS else extend_trace(single, hop)
    return frozenset(result)


def substitute(taint: Taint, mapped: Mapping[int, Taint]) -> Taint:
    """Replace symbolic inputs with the taint supplied by the caller."""
    result: Set[Item] = set()
    for item in taint:
        if is_symbolic(item):
            value = mapped.get(int(item.label.partition(":")[2]), CLEAN)
            result |= neutralize(value, item.neutralized)
        else:
            result.add(item)
    return frozenset(result)


class CallResolver:
    """Resolve calls against one module's functions, classes, and shared state."""

    def __init__(self, table: SymbolTable, project: Optional[ProjectFile] = None) -> None:
        self.table = table
        self.project = project
        self.summaries: Dict[str, "FuncSummary"] = {}
        self.globals: Env = {}
        self.class_state: Dict[str, Env] = {}
        self.closures: Dict[str, Env] = {}
        self.callers: Dict[str, Set[str]] = {}
        # References passed to each function's parameters anywhere in the module.
        self.parameter_references: Dict[str, Env] = {}
        self.on_parameter_change: Callable[[str], None] = lambda name: None
        self._callbacks: Dict[Tuple[int, str], List[ast.Call]] = {}

    # References

    def references(self, node: Optional[ast.AST], env: Env, ctx: TransferContext) -> Taint:
        """Return the in-file functions, classes, and instances a value may be."""
        if node is None:
            return CLEAN
        path = _access_path(node)
        if path is not None and env.get(REFERENCE_PREFIX + path):
            return env[REFERENCE_PREFIX + path]
        if isinstance(node, ast.Name):
            return self._name_reference(node.id, ctx)
        if isinstance(node, ast.Attribute):
            return self._member_references(node, env, ctx)
        if isinstance(node, ast.Call):
            return self._result_references(node, env, ctx)
        if isinstance(node, ast.Lambda):
            function = self.table.function_by_node.get(id(node))
            if function is None:
                return CLEAN
            return frozenset({make_reference("function", function.qualname)})
        children: Iterable[Optional[ast.AST]] = ()
        if isinstance(node, (ast.Subscript, ast.Await, ast.NamedExpr, ast.Starred)):
            children = (node.value,)
        elif isinstance(node, ast.IfExp):
            children = (node.body, node.orelse)
        elif isinstance(node, (ast.BoolOp, ast.Dict)):
            children = node.values
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            children = node.elts
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            children = (node.elt,)
        result = CLEAN
        for child in children:
            result = join(result, self.references(child, env, ctx))
        return result

    def _name_reference(self, name: str, ctx: TransferContext) -> Taint:
        if name in ctx.params:
            return CLEAN
        function = self.table.functions.get(ctx.scope_name)
        local = function.local_names if function is not None else ctx.local_names
        qualname = self.table.lookup(name, ctx.scope_name)
        if not qualname or (name in local and qualname != f"{ctx.scope_name}.{name}"):
            return CLEAN
        kind = "class" if qualname in self.table.classes else "function"
        return frozenset({make_reference(kind, qualname)})

    def _member_references(self, node: ast.Attribute, env: Env, ctx: TransferContext) -> Taint:
        result: Set[Item] = set()
        receiver = _access_path(node.value) or _TEMPORARY
        for reference in self.references(node.value, env, ctx):
            kind, class_name = reference.origin.label, reference.origin.kind
            if kind not in {"class", "super"} and kind not in _INSTANCE_KINDS:
                continue
            for method in self._methods(kind, class_name, node.attr):
                function = self.table.functions[method]
                bound_path = reference.label[4:] if kind == "super" else receiver
                if function.is_property:
                    self._depend(method, ctx)
                    summary = self.summaries.get(method)
                    if summary is not None:
                        result |= summary.return_references
                elif function.kind == "staticmethod":
                    result.add(make_reference("function", method))
                elif function.kind == "classmethod" or kind != "class":
                    result.add(make_reference("bound", method, bound_path))
                else:
                    result.add(make_reference("function", method))
            if kind != "super":
                result |= self.state(class_name).get(REFERENCE_PREFIX + node.attr, CLEAN)
                nested = f"{class_name}.{node.attr}"
                if nested in self.table.classes:
                    result.add(make_reference("class", nested))
        return frozenset(result)

    def _methods(self, kind: str, class_name: str, name: str) -> List[str]:
        found = [self.table.method(class_name, name, skip_first=kind == "super")]
        if kind == "self":
            # A subclass may override the method that ``self.name`` reaches.
            found.extend(
                self.table.classes[related].methods.get(name, "")
                for related in self.table.family(class_name)
                if related not in self.table.mro(class_name)
            )
        return [item for item in dict.fromkeys(found) if item]

    def _result_references(self, call: ast.Call, env: Env, ctx: TransferContext) -> Taint:
        if isinstance(call.func, ast.Name) and call.func.id == "super":
            function = self.table.functions.get(ctx.scope_name)
            if function is not None and function.owner:
                item = make_reference("super", function.owner, function.receiver)
                return frozenset({item})
        result: Set[Item] = set()
        for reference in self.references(call.func, env, ctx):
            kind, name = reference.origin.label, reference.origin.kind
            if kind == "class":
                result.add(make_reference("instance", name))
            elif kind in {"function", "bound"}:
                self._depend(name, ctx)
                summary = self.summaries.get(name)
                if summary is not None:
                    result |= summary.return_references
        if result:
            return frozenset(result)
        dotted = _node_name(call.func)
        if call.args and dotted and ctx.resolve(dotted) == "functools.partial":
            bound = len(call.args) - 1
            return frozenset(
                make_reference(
                    item.origin.label, item.origin.kind, item.label[4:], item.origin.line + bound
                )
                for item in self.references(call.args[0], env, ctx)
            )
        if isinstance(call.func, ast.Attribute) and call.func.attr in _ELEMENT_METHODS:
            return self.references(call.func.value, env, ctx)
        return CLEAN

    def bind_references(
        self, target: ast.AST, expression: Optional[ast.AST], env: Env, ctx: TransferContext
    ) -> None:
        """Update the references held by an assignment target."""
        if isinstance(target, (ast.Tuple, ast.List)):
            return
        path = _access_path(target)
        if path is None:
            return
        references = self.references(expression, env, ctx)
        key = REFERENCE_PREFIX + path
        _clear_descendants(env, key)
        env.pop(key, None)
        if references:
            env[key] = references
        if isinstance(target, ast.Subscript) and references:
            container = REFERENCE_PREFIX + (_access_path(target.value) or path)
            env[container] = join(env.get(container, CLEAN), references)

    def define(self, node: ast.AST, env: Env) -> None:
        """Bind a nested ``def`` or ``class`` statement."""
        function = self.table.function_by_node.get(id(node))
        info = self.table.class_by_node.get(id(node))
        if function is not None:
            item = make_reference("function", function.qualname)
            env[REFERENCE_PREFIX + function.node.name] = frozenset({item})
        elif info is not None:
            item = make_reference("class", info.qualname)
            env[REFERENCE_PREFIX + info.node.name] = frozenset({item})

    # Calls

    def targets(self, call: ast.Call, env: Env, ctx: TransferContext) -> List[Target]:
        result = []
        references = sorted(
            self.references(call.func, env, ctx),
            key=lambda item: (item.origin.label, item.origin.kind, item.label, item.origin.line),
        )
        for reference in references[:_MAX_TARGETS]:
            kind, name, offset = (
                reference.origin.label,
                reference.origin.kind,
                reference.origin.line,
            )
            if kind == "function":
                receiver = ""
                if self.table.functions[name].receiver and call.args:
                    receiver = _access_path(call.args[0]) or ""
                result.append(Target(name, receiver, offset))
            elif kind == "bound":
                result.append(Target(name, reference.label[4:], offset + 1))
            elif kind == "class":
                constructor = self.table.method(name, "__init__")
                if constructor:
                    result.append(Target(constructor, _TEMPORARY, offset + 1, name))
            elif kind in _INSTANCE_KINDS:
                method = self.table.method(name, "__call__")
                if method:
                    path = _access_path(call.func) or _TEMPORARY
                    result.append(Target(method, path, offset + 1))
        return result

    def applied(self, call: ast.Call, env: Env, ctx: TransferContext) -> List[Applied]:
        """Map a call's inputs to every function it may run."""
        targets = self.targets(call, env, ctx)
        if not targets:
            return self._applied_external(call, env, ctx)
        for target in targets:
            self._depend(target.qualname, ctx)
        self._bind_temporary(call, targets, env, ctx)
        result = []
        for target in targets:
            summary = self.summaries.get(target.qualname)
            if summary is None:
                continue
            self._pass_references(call, target, summary, env, ctx)
            mapped = map_summary_arguments(call, summary, env, ctx, target.skip)
            if summary.slots:
                fields = _field_taints(target.receiver, env)
                for index, slot in enumerate(summary.slots, len(summary.params)):
                    if slot.startswith("self:") and target.receiver and not target.constructs:
                        mapped[index] = fields(slot[len("self:") :])
                    else:
                        mapped[index] = self._slot_taint(slot, target, env, ctx)
            result.append(Applied(target, summary, mapped))
        return result

    def _applied_external(self, call: ast.Call, env: Env, ctx: TransferContext) -> List[Applied]:
        callee = self.project_callee(call, ctx)
        if not callee or self.project is None:
            return []
        summary = self.project.summary(callee, getattr(call, "lineno", 0))
        if summary is None:
            return []
        skip = 1 if self._inherited_name(call, ctx) else 0
        mapped = map_summary_arguments(call, summary, env, ctx, skip)
        return [Applied(Target(summary.qualname, skip=skip), summary, mapped)]

    def project_callee(self, call: ast.Call, ctx: TransferContext) -> str:
        """Return the name of the called function if another project file defines it."""
        if self.project is None:
            return ""
        inherited = self._inherited_name(call, ctx)
        if inherited:
            return inherited
        dotted = _node_name(call.func)
        root, _, member = dotted.partition(".")
        if not dotted or root in ctx.params | ctx.shadowed_names or root not in ctx.aliases:
            return ""
        if member in _TEXT_METHODS:
            return ""  # Probably an imported constant, as in ``QUERY.format(name)``.
        return self.project.callee(ctx.resolve(dotted))

    def _inherited_name(self, call: ast.Call, ctx: TransferContext) -> str:
        """Resolve ``self.method()`` when a base class in another file defines it.

        This includes ``super().method()``, and ``self.service.method()`` if the base
        class provides ``service``.
        """
        function = self.table.functions.get(ctx.scope_name)
        if self.project is None or function is None or not function.receiver:
            return ""
        if not isinstance(call.func, ast.Attribute):
            return ""
        receiver, member = call.func.value, call.func.attr
        through_super = (
            isinstance(receiver, ast.Call)
            and isinstance(receiver.func, ast.Name)
            and receiver.func.id == "super"
        )
        if through_super:
            if self.table.method(function.owner, member, skip_first=True):
                return ""
        else:
            root, _, name = _node_name(call.func).partition(".")
            if root != function.receiver or name.count(".") > 1:
                return ""
            if name.partition(".")[0] in self.table.members(function.owner):
                return ""
            member = name
        for name in self.table.mro(function.owner):
            for base in self.table.classes[name].node.bases:
                dotted = _node_name(base)
                if dotted.partition(".")[0] in ctx.aliases:
                    callee = self.project.callee(f"{ctx.resolve(dotted)}.{member}")
                    if callee:
                        return callee
        return ""

    def _pass_references(
        self,
        call: ast.Call,
        target: Target,
        summary: "FuncSummary",
        env: Env,
        ctx: TransferContext,
    ) -> None:
        """Record callbacks and objects passed as arguments."""
        known = self.parameter_references.setdefault(target.qualname, {})
        for index, name in enumerate(summary.params):
            argument = _argument_at(call, summary, index, target.skip)
            if argument is None or isinstance(argument, ast.Constant):
                continue
            passed = frozenset(map(strip_receiver, self.references(argument, env, ctx)))
            merged = join(known.get(name, CLEAN), passed)
            if merged != known.get(name, CLEAN):
                known[name] = merged
                self.on_parameter_change(target.qualname)

    def _bind_temporary(
        self, call: ast.Call, targets: Sequence[Target], env: Env, ctx: TransferContext
    ) -> None:
        """Give an unnamed receiver such as ``Service(x)`` a path for its fields."""
        _clear_descendants(env, _TEMPORARY)
        env.pop(_TEMPORARY, None)
        needs_value = any(item.receiver == _TEMPORARY and not item.constructs for item in targets)
        if not needs_value:
            return
        value = call.func.value if isinstance(call.func, ast.Attribute) else call.func
        if not self.bind(_TEMPORARY, value, env, ctx, call):
            taint = eval_expr(value, env, ctx)
            _clear_descendants(env, _TEMPORARY)
            env[_TEMPORARY] = taint

    def _slot_taint(self, slot: str, target: Target, env: Env, ctx: TransferContext) -> Taint:
        kind, _, name = slot.partition(":")
        if kind == "free":
            encloser = self.table.functions[target.qualname].encloser
            if self._shares_closure(ctx.scope_name, encloser, name):
                return _read_path(name, env)
            return CLEAN
        if not target.receiver or target.constructs:
            return CLEAN
        return _read_path(f"{target.receiver}.{name}", env)

    def _shares_closure(self, scope: str, encloser: str, name: str) -> bool:
        """Check that ``name`` is the same variable in the caller and the callee."""
        while encloser and name not in self.table.functions[encloser].local_names:
            encloser = self.table.functions[encloser].encloser
        while scope and scope in self.table.functions:
            if name in self.table.functions[scope].local_names:
                return scope == encloser
            scope = self.table.functions[scope].encloser
        return False

    def evaluate(self, call: ast.Call, env: Env, ctx: TransferContext) -> Optional[Taint]:
        """Return a resolved call's taint and apply its side effects."""
        callbacks = self.callbacks(call, env, ctx)
        if callbacks:
            values = CLEAN
            for callback in callbacks:
                values = join(values, self.evaluate(callback, env, ctx) or CLEAN)
            dotted = _node_name(call.func)
            return values if dotted.rpartition(".")[2] in {"map", "imap"} else None

        applied = self.applied(call, env, ctx)
        if not applied:
            return self._implicit_construction(call, env, ctx)
        result = CLEAN
        changes: Dict[str, Taint] = {}
        for item in applied:
            returned, effects = self._outcome(call, item)
            result = join(result, returned)
            for path, value in effects.items():
                if len(applied) > 1:
                    value = join(value, _read_path(path.lstrip("+"), env))
                changes[path] = join(changes.get(path, CLEAN), value)
        for path, value in changes.items():
            self._store(path, value, env, ctx, call)
        return result

    def _implicit_construction(
        self, call: ast.Call, env: Env, ctx: TransferContext
    ) -> Optional[Taint]:
        """Treat a class with no constructor of any kind as a clean value."""
        references = self.references(call.func, env, ctx)
        classes = [item.origin.kind for item in references if item.origin.label == "class"]
        if not classes or len(classes) != len(references):
            return None
        if any(
            self.table.classes[related].has_external_base
            for name in classes
            for related in self.table.mro(name)
        ):
            return None
        for argument in (*call.args, *(keyword.value for keyword in call.keywords)):
            eval_expr(argument, env, ctx)
        return CLEAN

    def _outcome(self, call: ast.Call, applied: Applied) -> Tuple[Taint, Dict[str, Taint]]:
        """Return taint for the result and for each changed caller path.

        Paths prefixed with ``+`` are added to the existing value instead of
        replacing it.
        """
        summary, target, mapped = applied.summary, applied.target, applied.mapped
        hop = Hop(
            getattr(call, "lineno", 0),
            summary.qualname,
            f"summary: via {summary.qualname}()",
            getattr(call, "col_offset", -1) + 1,
        )
        result = summary.intrinsic_return
        for index, kinds in summary.param_to_return.items():
            result = join(result, neutralize(mapped.get(index, CLEAN), kinds))

        changes: Dict[str, Taint] = {}
        for effect, symbolic in summary.effects.items():
            kind, _, name = effect.partition(":")
            value = summary_hop(substitute(symbolic, mapped), hop)
            if kind == "self":
                if target.constructs:
                    result = join(result, value)
                if target.receiver:
                    changes[f"{target.receiver}.{name}"] = value
            elif kind == "free":
                changes[name] = value
            elif kind == "global":
                changes["+" + name] = value
            elif kind == "arg":
                index_text, _, suffix = name.partition(":")
                argument = _argument_at(call, summary, int(index_text), target.skip)
                path = None if argument is None else _access_path(argument)
                if path is not None:
                    path = path + suffix if _path_depth(path + suffix) <= 2 else path
                    changes["+" + path] = join(changes.get("+" + path, CLEAN), value)
        return summary_hop(result, hop), changes

    def _store(
        self, path: str, value: Taint, env: Env, ctx: TransferContext, node: ast.AST
    ) -> None:
        weak = path.startswith("+")
        path = path.lstrip("+")
        if _path_depth(path) > 2:
            while _path_depth(path) > 2:
                path = path.rpartition("[" if path.endswith("]") else ".")[0]
            weak = True
        if weak:
            if value:
                env[path] = join(env.get(path, CLEAN), value)
        elif path == _path_root(path):
            _clear_descendants(env, path)
            env[path] = value
        else:
            _set_field(path, value, env, node, "stored by call")
        record_mutation(path, value, env, ctx)

    def bind(
        self, path: str, expression: ast.AST, env: Env, ctx: TransferContext, node: ast.AST
    ) -> bool:
        """Keep an object's fields separate when it is created or aliased."""
        source = _access_path(expression)
        if source is not None:
            references = self.references(expression, env, ctx)
            if source == path or not any(
                item.origin.label in _INSTANCE_KINDS for item in references
            ):
                return False
            fields = {
                path + key[len(source) :]: env[key] for key in list(_descendant_keys(env, source))
            }
            base = env.get(source, CLEAN)
        else:
            if isinstance(expression, ast.Await):
                expression = expression.value
            if not isinstance(expression, ast.Call):
                return False
            targets = self.targets(expression, env, ctx)
            if not targets or not all(item.constructs for item in targets):
                return False
            eval_expr(expression, env, ctx)
            fields = {
                path + key[len(_TEMPORARY) :]: env[key]
                for key in list(_descendant_keys(env, _TEMPORARY))
            }
            base = CLEAN
        _clear_descendants(env, path)
        env[path] = base
        for key, value in fields.items():
            if _path_depth(key) <= 2:
                _set_field(key, value, env, node, "assignment")
            else:
                env[path] = join(env[path], value)
        return True

    def attribute(self, node: ast.Attribute, env: Env, ctx: TransferContext) -> Taint:
        """Return taint from a property or from state set by other methods."""
        if node.attr not in self.table.property_names and not any(
            node.attr in state for state in self.class_state.values()
        ):
            return CLEAN
        result = CLEAN
        for reference in self.references(node.value, env, ctx):
            kind, class_name = reference.origin.label, reference.origin.kind
            if kind not in _INSTANCE_KINDS and kind != "class":
                continue
            method = self.table.method(class_name, node.attr)
            if method and self.table.functions[method].is_property:
                call = ast.copy_location(ast.Call(func=node, args=[], keywords=[]), node)
                self._depend(method, ctx)
                summary = self.summaries.get(method)
                if summary is not None:
                    target = Target(method, _access_path(node.value) or "", 1)
                    mapped = {
                        index: self._slot_taint(slot, target, env, ctx)
                        for index, slot in enumerate(summary.slots, len(summary.params))
                    }
                    result = join(result, self._outcome(call, Applied(target, summary, mapped))[0])
            path = _access_path(node)
            receiver = self._receiver_name(ctx)
            tracked = path is not None and path in env
            if not tracked and _node_name(node.value) != receiver:
                result = join(result, self.state(class_name).get(node.attr, CLEAN))
        return result

    def _receiver_name(self, ctx: TransferContext) -> str:
        function = self.table.functions.get(ctx.scope_name)
        return function.receiver if function is not None else ""

    def callbacks(self, call: ast.Call, env: Env, ctx: TransferContext) -> List[ast.Call]:
        """Return the in-file calls made by a library call that takes a callback."""
        name = (_node_name(call.func) or getattr(call.func, "attr", "")).rpartition(".")[2]
        canonical = ctx.resolve(name).rpartition(".")[2] if name else ""
        name = canonical or name
        if (
            name not in _DIRECT_INVOKERS
            and name not in _TUPLE_INVOKERS
            and name not in _KEY_INVOKERS
        ):
            return []
        cache_key = (id(call), name)
        if cache_key not in self._callbacks:
            self._callbacks[cache_key] = _callback_calls(call, name)
        candidates = self._callbacks[cache_key]
        if not candidates or self.references(call.func, env, ctx):
            return []
        return [item for item in candidates if self.targets(item, env, ctx)]

    # Shared state

    def state(self, class_name: str) -> Env:
        """Return state stored on instances by related classes."""
        result: Env = {}
        for related in self.table.family(class_name):
            for name, taint in self.class_state.get(related, {}).items():
                result[name] = join(result.get(name, CLEAN), taint)
        return result

    def _depend(self, callee: str, ctx: TransferContext) -> None:
        self.callers.setdefault(callee, set()).add(ctx.scope_name)

    def shared_env(self, function: Function) -> Env:
        """Return module and closure values visible when a function starts."""
        env: Env = {}
        for key, value in self.globals.items():
            if _path_root(key.removeprefix(REFERENCE_PREFIX)) in function.global_names:
                env[key] = value
        scope = function.encloser
        found: Set[str] = set()
        while scope:
            available = self.closures.get(scope, {})
            visible = (function.free_names & self.table.functions[scope].local_names) - found
            for key, value in available.items():
                if _path_root(key.removeprefix(REFERENCE_PREFIX)) in visible:
                    env[key] = value
            found |= visible
            scope = self.table.functions[scope].encloser
        return env


def _field_taints(receiver: str, env: Env) -> Callable[[str], Taint]:
    """Read many fields of one object without searching the environment each time."""
    if not receiver:
        return lambda name: CLEAN
    whole = CLEAN
    groups: Dict[str, Env] = {}
    prefix = receiver + "."
    for key, value in env.items():
        if not value:
            continue
        if key == receiver or _is_descendant(receiver, key):
            whole = join(whole, value)
        elif key.startswith(prefix):
            root = _path_root(key[len(prefix) :])
            groups.setdefault(root, {})[key] = value

    def read(name: str) -> Taint:
        found = groups.get(_path_root(name))
        return whole if found is None else join(whole, _read_path(prefix + name, found))

    return read


def strip_receiver(reference: Item) -> Item:
    """Drop a receiver path that has no meaning outside the current function."""
    return Item("REF:", reference.origin, frozenset())


def split_mutation(key: str, root: str) -> str:
    """Return the field suffix of a recorded parameter mutation."""
    path = key[len(MUTATION_PREFIX) :]
    return path[len(root) :] if path == root or _is_descendant(path, root) else ""


def _argument_at(
    call: ast.Call, summary: "FuncSummary", index: int, skip: int
) -> Optional[ast.expr]:
    name = summary.params[index]
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    position = index - skip
    if index < summary.positional_count and 0 <= position < len(call.args):
        if not any(isinstance(item, ast.Starred) for item in call.args[: position + 1]):
            return call.args[position]
    return None


def _callback_calls(call: ast.Call, name: str) -> List[ast.Call]:
    keywords = {item.arg: item.value for item in call.keywords if item.arg}
    callback: Optional[ast.expr] = None
    arguments: List[ast.expr] = []
    named: List[ast.keyword] = []
    if name in _DIRECT_INVOKERS:
        position = _DIRECT_INVOKERS[name]
        if len(call.args) > position:
            callback = call.args[position]
            arguments = list(call.args[position + 1 :])
            named = list(call.keywords)
    elif name in _TUPLE_INVOKERS:
        keyword_name, position, tuple_position = _TUPLE_INVOKERS[name]
        callback = keywords.get(keyword_name)
        if callback is None and len(call.args) > position:
            callback = call.args[position]
        packed = keywords.get("args")
        if packed is None and len(call.args) > tuple_position:
            packed = call.args[tuple_position]
        if isinstance(packed, (ast.Tuple, ast.List)):
            arguments = list(packed.elts)
        elif packed is not None:
            arguments = [ast.copy_location(ast.Starred(packed, ast.Load()), packed)]
        if "kwargs" in keywords:
            named = [ast.keyword(None, keywords["kwargs"])]
    else:
        callback = keywords.get("key")
        if name == "sort" and isinstance(call.func, ast.Attribute):
            arguments = [call.func.value]
        else:
            arguments = list(call.args[:1])
    if callback is None or isinstance(callback, (ast.Constant, ast.Starred)):
        return []
    synthetic = ast.Call(func=callback, args=arguments, keywords=named)
    return [ast.copy_location(synthetic, call)]
