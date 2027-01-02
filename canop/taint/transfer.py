"""Python AST taint transfer and post-fixpoint sink collection."""

import ast
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import (
    TYPE_CHECKING,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
)

from .lattice import (
    CLEAN,
    NOT_TEXT,
    OPAQUE,
    PATH_OBJECT,
    RELATIVE,
    RESOLVED,
    SQL_VALUE,
    Env,
    Hop,
    Item,
    Origin,
    Taint,
    extend_trace,
    is_hit,
    join,
    neutralize,
    without_facts,
)
from .python_models import (
    ImportMap,
    dotted_name,
    find_http_clients,
    http_client_library,
    is_clean_context_call,
    is_number_name,
    local_imports,
)
from .specs import SinkSpec, SourceSpec, TaintSpecs

if TYPE_CHECKING:
    from .summaries import FuncSummary

_NOT_CONSTANT = object()
MUTATION_PREFIX = "\0mut:"
_CONTAINER_ONLY_METHODS = frozenset(
    {"append", "appendleft", "extend", "extendleft", "insert", "setdefault"}
)
_MUTATING_METHODS = _CONTAINER_ONLY_METHODS | frozenset(
    {"add", "push", "put", "put_nowait", "update", "write", "writelines"}
)
_DATABASE_RECEIVER_WORDS = frozenset(
    {"cur", "cursor", "cnx", "conn", "connection", "database", "db", "objects", "session"}
)
_NAME_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_SQL_STATEMENT = re.compile(
    r"^\s*(?:select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from|replace\s+into"
    r"|(?:create|alter|drop|truncate)\s+(?:table|database|index|view|schema|user|role))\b",
    re.IGNORECASE | re.DOTALL,
)
# SQLAlchemy methods that send their arguments as bound parameters.
_SQL_BINDING_METHODS = frozenset({"filter_by", "ilike", "in_", "like", "not_in", "notin_"})
# Text before an inserted value, as in ``name = '`` or ``id = ``.
_SQL_VALUE_POSITION = re.compile(r"(?:(?:[=<>]|\blike)\s*[\"']?%?|'%?)$", re.IGNORECASE)
_PLACEHOLDERS = {
    "%": re.compile(r"%(?:\(\w+\))?[sr]"),
    "{": re.compile(r"\{[^{}]*\}"),
}
# Imported helpers that say they escape SQL, such as ``quote_identifier``.
_SQL_ESCAPE_NAME = re.compile(
    r"(?:escape|quote|sanitize)_?(?:\w*_)?(?:sql|sqlite|mysql|postgres|ident|identifier|name"
    r"|table|column|literal)(?:_|$)|^(?:sql|sqlite|mysql)_?(?:escape|quote)",
    re.IGNORECASE,
)
_SQL_COMPOSERS = frozenset({"psycopg.sql", "psycopg2.sql"})
_SAFE_YAML_LOADERS = frozenset({"BaseLoader", "CBaseLoader", "CSafeLoader", "SafeLoader"})
# Methods that build URLs within the same site when they come from another file.
_LOCAL_URL_NAME = re.compile(
    r"^(?:get|build|make)_(?:\w+_)?url$|(?:^|_)url_for$|reverse(?:_lazy)?$"
)
# Names such as ``get_next_url`` return a URL that the visitor chose.
_CHOSEN_URL_NAME = re.compile(
    r"back|callback|continue|dest|external|next|redirect|refer|return|target", re.IGNORECASE
)
# Clients of something other than a web server, as in ``redis_client``.
_OTHER_CLIENTS = frozenset(
    {"cache", "database", "db", "django", "flask", "memcache", "redis", "sql", "test", "user"}
)
_HTTP_CLIENT_WORDS = frozenset({"client", "http", "session"})
# Objects with an ``execute`` method that is not about SQL.
_OTHER_EXECUTORS = frozenset(
    {"client", "command", "executor", "gql", "graphql", "http", "job", "runner", "service", "task"}
)
_PATH_CONSTRUCTORS = frozenset({"pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath"})
# Parts of a ``pathlib`` path that contain no folders.
_PATH_NAMES = frozenset({"name", "stem", "suffix"})
_PATH_RESOLVERS = frozenset({"os.path.abspath", "os.path.normpath", "os.path.realpath"})
# Calls that return their input as text without escaping it.
_TEXT_FUNCTIONS = frozenset(
    {"str", "next", "list", "sorted", "reversed", "iter", "urllib.parse.unquote"}
    | {"urllib.parse.unquote_plus", "html.unescape", "base64.b64decode"}
    | {"base64.urlsafe_b64decode"}
)
_TEXT_METHODS = frozenset(
    {"capitalize", "casefold", "decode", "encode", "expandtabs", "format", "get", "getlist"}
    | {"items", "join", "keys", "ljust", "lower", "lstrip", "partition", "pop", "removeprefix"}
    | {"removesuffix", "replace", "rjust", "rpartition", "rsplit", "rstrip", "split"}
    | {"splitlines", "strip", "swapcase", "title", "upper", "values", "zfill"}
)
# Returned from a Flask view, these are sent as JSON.
_JSON_SOURCES = frozenset({"flask.request.json", "flask.request.get_json"})
# Request attributes set by the server, or limited to the current site.
_SERVER_ATTRIBUTES = frozenset(
    {"app", "method", "resolver_match", "session", "site", "state", "user"}
)
# The address of the current page, which is safe to redirect to.
_OWN_URLS = frozenset({"request.base_url", "request.path", "request.path_info", "request.url"})
_FIXED_HOST = re.compile(r"https?://[^/?#\\@]+[/?#]", re.IGNORECASE)
_LOCAL_URL = re.compile(r"/[^/\\]")
_PATH_START = re.compile(r"(?<![:/])/(?!/)")  # Not the slashes in ``://``.


class AppliedCall(Protocol):
    """One in-file function a call may run, with taint mapped to its inputs."""

    @property
    def summary(self) -> "FuncSummary": ...

    @property
    def mapped(self) -> Mapping[int, Taint]: ...


class CallModel(Protocol):
    """In-file call resolution, implemented by ``calls.CallResolver``."""

    def evaluate(self, call: ast.Call, env: Env, ctx: "TransferContext") -> Optional[Taint]: ...

    def applied(
        self, call: ast.Call, env: Env, ctx: "TransferContext"
    ) -> Sequence[AppliedCall]: ...

    def callbacks(self, call: ast.Call, env: Env, ctx: "TransferContext") -> Sequence[ast.Call]: ...

    def project_callee(self, call: ast.Call, ctx: "TransferContext") -> str: ...

    def attribute(self, node: ast.Attribute, env: Env, ctx: "TransferContext") -> Taint: ...

    def bind(
        self, path: str, expression: ast.AST, env: Env, ctx: "TransferContext", node: ast.AST
    ) -> bool: ...

    def bind_references(
        self, target: ast.AST, expression: Optional[ast.AST], env: Env, ctx: "TransferContext"
    ) -> None: ...

    def define(self, node: ast.AST, env: Env) -> None: ...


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
    calls: Optional[CallModel] = None
    scope_name: str = ""
    # Parameters whose in-place changes are visible to the caller.
    symbolic_params: Dict[str, str] = field(default_factory=dict)
    scope: Optional[ast.AST] = None
    # Names bound once at module level to text known before the scan.
    module_strings: Dict[str, str] = field(default_factory=dict)
    # Names that hold an HTTP client, and the library it comes from.
    http_clients: Dict[str, str] = field(default_factory=dict)
    # The return value is sent to the browser as HTML.
    html_view: bool = False

    @classmethod
    def from_module(
        cls,
        module: ast.Module,
        scope: Optional[ast.AST] = None,
        specs: Optional[TaintSpecs] = None,
        import_map: Optional[ImportMap] = None,
        taint_mode: str = "balanced",
        base_context: Optional["TransferContext"] = None,
    ) -> "TransferContext":
        from pathlib import Path

        if base_context is not None:
            import_map = ImportMap(base_context.aliases, base_context.imports)
        elif import_map is None:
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
            outer_names = _outer_names(scope)
            local_assigned_names = _assigned_names(scope)
            local_names = _assigned_names(scope, include_imports=True) - outer_names
            scoped_imports = local_imports(scope)
            if scoped_imports.aliases:
                import_map = ImportMap(
                    {**import_map.aliases, **scoped_imports.aliases},
                    import_map.imports | scoped_imports.imports,
                )
        shadowed_names = (
            base_context.shadowed_names | local_assigned_names
            if base_context is not None
            else _assigned_names(module) | local_assigned_names
        )
        module_constants = (
            base_context.module_constants
            if base_context is not None
            else _module_collection_constants(module)
        )
        if base_context is not None:
            specs = base_context.specs
        elif specs is None:
            specs = TaintSpecs.load(Path(__file__).parents[1] / "rules")
        clients = (
            find_http_clients(module, import_map)
            if base_context is None
            else dict(base_context.http_clients)
        )
        if params or local_assigned_names:
            # Local names hide the clients of other functions.
            own = find_http_clients(scope, import_map) if scope is not None else {}
            clients = {
                name: library
                for name, library in clients.items()
                if name not in params | local_assigned_names
            } | own
        return cls(
            specs if base_context is None else base_context.specs,
            set(import_map.imports),
            dict(import_map.aliases),
            params,
            module_constants,
            shadowed_names,
            local_names,
            taint_mode if base_context is None else base_context.taint_mode,
            module,
            scope=scope,
            module_strings=(
                _module_strings(module) if base_context is None else base_context.module_strings
            ),
            http_clients=clients,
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
    trace_sink_line: Optional[int] = None
    trace_sink_col: Optional[int] = None
    trace_sink_name: Optional[str] = None


def _node_name(node: ast.AST) -> str:
    name = dotted_name(node)
    if name:
        return name
    if isinstance(node, ast.Subscript):
        return _node_name(node.value)
    return ""


def _chained_name(node: ast.AST) -> str:
    """Name a receiver chain containing calls, e.g. ``get_cursor().execute``."""
    name = _node_name(node)
    if name:
        return name
    if isinstance(node, ast.Call):
        base = _chained_name(node.func)
        return f"{base}()" if base else ""
    if isinstance(node, ast.Attribute):
        base = _chained_name(node.value)
        return f"{base}.{node.attr}" if base else ""
    if isinstance(node, (ast.Await, ast.Subscript)):
        return _chained_name(node.value)
    return ""


def _assigned_names(scope: ast.AST, include_imports: bool = False) -> Set[str]:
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
            names.update(item.asname or item.name.split(".", 1)[0] for item in node.names)
        elif include_imports and isinstance(node, ast.ImportFrom):
            names.update(item.asname or item.name for item in node.names if item.name != "*")
        stack.extend(ast.iter_child_nodes(node))
    return names


def _outer_names(scope: ast.AST) -> Set[str]:
    return {
        name
        for node in ast.walk(scope)
        if isinstance(node, (ast.Global, ast.Nonlocal))
        for name in node.names
    }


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
        value: Optional[ast.expr]
        if isinstance(statement, ast.Assign):
            targets = statement.targets
            value = statement.value
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
            value = statement.value
        else:
            assigned_names = _assigned_names(statement)
            constants.difference_update(assigned_names)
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
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Name):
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


def _module_strings(module: ast.Module) -> Dict[str, str]:
    bindings: Dict[str, int] = {}
    for node in ast.walk(module):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            bindings[node.id] = bindings.get(node.id, 0) + 1
    strings: Dict[str, str] = {}
    for statement in module.body:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            continue
        target = statement.targets[0]
        if isinstance(target, ast.Name) and bindings[target.id] == 1:
            text, complete = _leading_text(_text_parts(statement.value), strings)
            if complete:
                strings[target.id] = text
    return strings


def _text_parts(node: ast.AST) -> List[ast.AST]:
    """Split string building into its parts, from left to right."""
    if isinstance(node, ast.JoinedStr):
        return list(node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [*_text_parts(node.left), *_text_parts(node.right)]
    return [node]


def _leading_text(parts: Sequence[ast.AST], strings: Mapping[str, str]) -> Tuple[str, bool]:
    """Return the known text at the start, and whether all parts are known."""
    text = ""
    for part in parts:
        if isinstance(part, ast.FormattedValue) and part.format_spec is None:
            part = part.value
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            text += part.value
        elif isinstance(part, ast.Name) and part.id in strings:
            text += strings[part.id]
        else:
            return text, False
    return text, True


def _known_strings(ctx: TransferContext) -> Mapping[str, str]:
    hidden = (ctx.params | ctx.local_names) & ctx.module_strings.keys()
    if not hidden:
        return ctx.module_strings
    return {name: text for name, text in ctx.module_strings.items() if name not in hidden}


def _facts_after(prefix: str, seen: str) -> Set[str]:
    """Return what text placed after a fixed prefix can no longer change."""
    facts = {RELATIVE}
    if _FIXED_HOST.match(prefix) or "?" in seen or "#" in seen:
        facts |= {"redirect", "ssrf"}
    elif _LOCAL_URL.match(prefix):
        facts.add("redirect")
    return facts


def _is_sql_value(before: str, after: str) -> bool:
    # ``= {table}.id`` names a column instead.
    return bool(_SQL_VALUE_POSITION.search(before)) and after[:1] not in {".", "("}


def _build_text(parts: Sequence[ast.AST], env: Env, ctx: TransferContext, node: ast.AST) -> Taint:
    """Join string parts, keeping track of what the text before each one fixes."""
    strings = _known_strings(ctx)
    result = CLEAN
    seen = ""
    before = ""
    fixed = False
    for index, part in enumerate(parts):
        taint = eval_expr(part, env, ctx)
        if taint and (fixed or seen):
            prefix, _ = _leading_text(parts[:index], strings)
            taint = neutralize(taint, _facts_after(prefix, seen))
            if fixed and not prefix and _PATH_START.search(seen):
                taint = neutralize(taint, "ssrf")  # As in ``f"{base_url}/{name}"``.
        if taint and _is_sql_value(before, _leading_text(parts[index + 1 :], strings)[0]):
            taint = neutralize(taint, SQL_VALUE)
        result = join(result, taint)
        text, complete = _leading_text([part], strings)
        before = before + text if complete else ""
        if complete:
            seen += text
        elif not taint:
            fixed = True
    return _record_hop(without_facts(result, {NOT_TEXT}), node, _expr_label(node), "propagation")


def _format_text(template: ast.AST, values: Taint, mark: str, ctx: TransferContext) -> Taint:
    """Apply what a template's leading text fixes to the values inserted in it."""
    values = without_facts(values, {NOT_TEXT})
    text, complete = _leading_text(_text_parts(template), _known_strings(ctx))
    pieces = _PLACEHOLDERS[mark].split(text)
    if complete and len(pieces) > 1 and all(map(_is_sql_value, pieces, pieces[1:])):
        values = neutralize(values, SQL_VALUE)
    prefix = text.partition(mark)[0]
    return neutralize(values, _facts_after(prefix, prefix)) if prefix else values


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


@lru_cache(maxsize=65536)
def _path_parts(path: str) -> Tuple[str, ...]:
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
    return tuple(parts)


def _is_descendant(path: str, parent: str) -> bool:
    return path.startswith(parent + ".") or path.startswith(parent + "[")


def _descendant_keys(env: Env, parent: str) -> Iterable[str]:
    prefixes = (parent + ".", parent + "[")
    return [key for key in env if key.startswith(prefixes)]


def _read_path(path: str, env: Env) -> Taint:
    parts = _path_parts(path)
    root = parts[0]
    result = env.get(root, CLEAN)
    prefix = root
    for segment in parts[1:]:
        prefix += segment if segment.startswith("[") else "." + segment
        result = join(result, env.get(prefix, CLEAN))
    for key in _descendant_keys(env, path):
        result = join(result, neutralize(env[key], NOT_TEXT))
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


def _record_hop(taint: Taint, node: ast.AST, variable: str, note: str) -> Taint:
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


def map_summary_arguments(
    call: ast.Call,
    summary: "FuncSummary",
    env: Env,
    ctx: TransferContext,
    skip: int = 0,
) -> Dict[int, Taint]:
    """Map call arguments to summary parameters, skipping already bound positions."""
    params = summary.params
    positional_count = summary.positional_count
    varargs_index = summary.varargs_index
    kwargs_index = summary.kwargs_index
    mapped = {index: CLEAN for index in range(len(params))}
    positional_index = min(skip, positional_count)
    for argument in call.args:
        value_node = argument.value if isinstance(argument, ast.Starred) else argument
        value = eval_expr(value_node, env, ctx)
        if isinstance(argument, ast.Starred):
            if varargs_index is not None:
                mapped[varargs_index] = join(mapped[varargs_index], value)
            for index in range(positional_index, positional_count):
                mapped[index] = join(mapped[index], value)
            positional_index = positional_count
            continue
        if positional_index < positional_count:
            mapped[positional_index] = join(mapped[positional_index], value)
            positional_index += 1
        elif varargs_index is not None:
            mapped[varargs_index] = join(mapped[varargs_index], value)
        else:
            for index in range(positional_count):
                mapped[index] = join(mapped[index], value)

    param_indexes = {name: index for index, name in enumerate(params)}
    for keyword in call.keywords:
        value = eval_expr(keyword.value, env, ctx)
        if keyword.arg is None:
            if kwargs_index is not None:
                mapped[kwargs_index] = join(mapped[kwargs_index], value)
            for index in range(len(params)):
                mapped[index] = join(mapped[index], value)
            continue
        parameter_index = param_indexes.get(keyword.arg)
        if parameter_index is not None:
            mapped[parameter_index] = join(mapped[parameter_index], value)
        elif kwargs_index is not None:
            mapped[kwargs_index] = join(mapped[kwargs_index], value)
    return mapped


def record_mutation(path: str, value: Taint, env: Env, ctx: Optional[TransferContext]) -> None:
    """Remember an in-place change to a parameter so callers can see it."""
    if ctx is None or not value:
        return
    label = ctx.symbolic_params.get(_path_root(path))
    if label is None:
        return
    # A parameter that was rebound no longer refers to the caller's object.
    if any(item.label == label for item in env.get(_path_root(path), CLEAN)):
        key = MUTATION_PREFIX + path
        env[key] = join(env.get(key, CLEAN), value)


def _mutate_receiver(call: ast.Call, env: Env, ctx: TransferContext) -> None:
    """Model built-in container methods that store their arguments."""
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _MUTATING_METHODS:
        return
    receiver = call.func.value
    path = _access_path(receiver) or _target_root(receiver)
    if path is None or path in ctx.aliases:
        return
    if call.func.attr not in _CONTAINER_ONLY_METHODS and _is_database_name(_node_name(receiver)):
        return
    value = _argument_taint(call, env, ctx)
    if value:
        value = neutralize(value, NOT_TEXT)
        value = _record_hop(value, call, path, "stored by " + call.func.attr)
        env[path] = join(env.get(path, CLEAN), value)
        record_mutation(path, value, env, ctx)


def _argument_taint(call: ast.Call, env: Env, ctx: TransferContext) -> Taint:
    method = call.func.attr if isinstance(call.func, ast.Attribute) else None
    positional = keywords = CLEAN
    for argument in call.args:
        positional = join(positional, eval_expr(argument, env, ctx))
    for keyword in call.keywords:
        keywords = join(keywords, eval_expr(keyword.value, env, ctx))
    if method in _SQL_BINDING_METHODS:
        positional = neutralize(positional, "sql")
        keywords = neutralize(keywords, "sql")
    elif method == "values":
        keywords = neutralize(keywords, "sql")
    return join(positional, keywords)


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
        canonical.startswith(imported + ".") or canonical == imported for imported in ctx.imports
    ):
        return spec
    return None


def _is_session(dotted: str, ctx: TransferContext) -> bool:
    """Flask signs session data, so users cannot change what the server stored."""
    canonical = ctx.resolve(dotted)
    return canonical == "flask.session" or canonical.startswith("flask.session.")


def eval_expr(expr: ast.AST, env: Env, ctx: TransferContext) -> Taint:
    """Evaluate an expression to taint, applying source and sanitizer models."""
    if isinstance(expr, ast.Constant):
        return CLEAN
    if isinstance(expr, ast.Name):
        return CLEAN if _is_session(expr.id, ctx) else _read_path(expr.id, env)
    if isinstance(expr, ast.Compare):
        for child in (expr.left, *expr.comparators):
            eval_expr(child, env, ctx)
        return CLEAN
    if isinstance(expr, (ast.Attribute, ast.Subscript)):
        dotted = _node_name(expr)
        if dotted:
            if _is_session(dotted, ctx):
                return CLEAN
            if "request" in ctx.params:
                root, _, attribute = dotted.partition(".")
                if root == "request" and attribute.partition(".")[0] in _SERVER_ATTRIBUTES:
                    return _read_path(dotted, env) if dotted in env else CLEAN
                if dotted in _OWN_URLS:
                    return neutralize(_read_path("request", env), "redirect")
            source = ctx.specs.match_source(dotted, "attr", ctx)
            if source is not None:
                if isinstance(expr, ast.Subscript) and _names_a_number(source, expr.slice):
                    return CLEAN
                taint = _source_taint(source, expr)
                if isinstance(expr, ast.Attribute) and source.name in _JSON_SOURCES:
                    return neutralize(taint, NOT_TEXT)
                return taint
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
            result = without_facts(result, {NOT_TEXT})
        else:
            path = _access_path(expr)
            result = _read_path(path, env) if path is not None else eval_expr(expr.value, env, ctx)
            if ctx.calls is not None:
                result = join(result, ctx.calls.attribute(expr, env, ctx))
            if expr.attr in _PATH_NAMES:
                result = _file_name(result)
        return _record_hop(result, expr, _expr_label(expr), "propagation")
    if isinstance(expr, ast.Call):
        if ctx.calls is not None:
            known = ctx.calls.evaluate(expr, env, ctx)
            if known is not None:
                return known
        _mutate_receiver(expr, env, ctx)
        dotted = _node_name(expr.func)
        if dotted:
            if dotted == "request.get_full_path" and "request" in ctx.params:
                return neutralize(_read_path("request", env), "redirect")
            source = ctx.specs.match_source(dotted, "call", ctx)
            if source is not None:
                taint = _source_taint(source, expr)
                return neutralize(taint, NOT_TEXT) if source.name in _JSON_SOURCES else taint
            owner, _, member = dotted.rpartition(".")
            if member == "get" and expr.args:
                source = ctx.specs.match_source(owner, "attr", ctx)
                if source is not None and _names_a_number(source, expr.args[0]):
                    return CLEAN

            sanitizer = _match_sanitizer(dotted, ctx)
            if sanitizer is not None:
                value = _argument_taint(expr, env, ctx)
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

            if ctx.calls is not None and ctx.calls.project_callee(expr, ctx):
                _argument_taint(expr, env, ctx)
                return CLEAN

            result = CLEAN
            if isinstance(expr.func, ast.Attribute):
                result = join(result, eval_expr(expr.func.value, env, ctx))
            arguments = _argument_taint(expr, env, ctx)
            if method == "format" and isinstance(expr.func, ast.Attribute):
                arguments = _format_text(expr.func.value, arguments, "{", ctx)
            result = _call_facts(join(result, arguments), canonical, method)
            if method == "replace" and _removes_quotes(expr):
                result = neutralize(result, "xpath")
            return _record_hop(result, expr, dotted, "call propagation")

        if ctx.calls is not None and ctx.calls.project_callee(expr, ctx):
            _argument_taint(expr, env, ctx)
            return CLEAN
        result = CLEAN
        if isinstance(expr.func, ast.Attribute):
            result = eval_expr(expr.func.value, env, ctx)
        arguments = _argument_taint(expr, env, ctx)
        method = expr.func.attr if isinstance(expr.func, ast.Attribute) else None
        if method is not None and ctx.specs.is_clean_call("", method):
            return CLEAN
        if method == "format" and isinstance(expr.func, ast.Attribute):
            arguments = _format_text(expr.func.value, arguments, "{", ctx)
        result = _call_facts(join(result, arguments), "", method)
        if method == "replace" and _removes_quotes(expr):
            result = neutralize(result, "xpath")
        return _record_hop(result, expr, _expr_label(expr), "propagation")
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
        targets: Set[str] = set()
        for generator in expr.generators:
            iterable_taint = eval_expr(generator.iter, local_env, ctx)
            targets |= _assigned_names(generator.target)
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
                    eval_expr(expr.generators[0].iter, env, ctx) if expr.generators else CLEAN,
                    CLEAN,
                ),
            )
        for key, value in local_env.items():
            if value and key not in env and _path_root(key) not in targets:
                env[key] = value
            elif key in env and key not in targets:
                env[key] = join(env[key], value)
        return _record_hop(result, expr, "comprehension", "comprehension")
    if isinstance(expr, ast.Dict):
        members = (item for pair in zip(expr.keys, expr.values) for item in pair if item)
        return neutralize(_join_expressions(members, env, ctx, expr), NOT_TEXT)
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return neutralize(_join_expressions(expr.elts, env, ctx, expr), NOT_TEXT)
    if isinstance(expr, ast.JoinedStr):
        return _build_text(expr.values, env, ctx, expr)
    if isinstance(expr, ast.FormattedValue):
        expressions = [expr.value]
        if expr.format_spec is not None:
            expressions.append(expr.format_spec)
        return _join_expressions(expressions, env, ctx, expr)
    if isinstance(expr, ast.IfExp):
        eval_expr(expr.test, env, ctx)  # Decides which value is used, but is not part of it.
        return _join_expressions((expr.body, expr.orelse), env, ctx, expr)
    if isinstance(expr, ast.BoolOp):
        return _join_expressions(expr.values, env, ctx, expr)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _build_text(_text_parts(expr), env, ctx, expr)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod):
        inserted = _format_text(expr.left, eval_expr(expr.right, env, ctx), "%", ctx)
        result = join(eval_expr(expr.left, env, ctx), inserted)
        return _record_hop(result, expr, _expr_label(expr), "propagation")
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div) and "pathlib" in ctx.imports:
        return neutralize(_join_expressions((expr.left, expr.right), env, ctx, expr), PATH_OBJECT)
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


def _names_a_number(source: SourceSpec, key: ast.AST) -> bool:
    """Match ``self.kwargs["pk"]``, which Django normally converts to a number."""
    return (
        source.label == "URL_PARAMETER"
        and isinstance(key, ast.Constant)
        and is_number_name(str(key.value))
    )


def _removes_quotes(call: ast.Call) -> bool:
    return bool(call.args) and isinstance(call.args[0], ast.Constant) and call.args[0].value == "'"


def _call_facts(result: Taint, canonical: str, method: Optional[str]) -> Taint:
    """Record what a library call says about the value it returns."""
    name = canonical.rpartition(".")[2] or method or ""
    if _SQL_ESCAPE_NAME.search(name) or canonical.rpartition(".")[0] in _SQL_COMPOSERS:
        result = neutralize(result, "sql")
    if _LOCAL_URL_NAME.search(name) and not _CHOSEN_URL_NAME.search(name):
        result = neutralize(result, "redirect")
    if method == "render":
        result = neutralize(result, "xss")  # Templates escape the values they insert.
    if canonical in _PATH_CONSTRUCTORS:
        return neutralize(result, {PATH_OBJECT, OPAQUE})
    if canonical in _PATH_RESOLVERS or method == "resolve":
        return neutralize(result, {RESOLVED, OPAQUE})
    if canonical == "str" or method in {"join", "format"}:
        return without_facts(result, {NOT_TEXT, PATH_OBJECT})
    if canonical in _TEXT_FUNCTIONS or (method in _TEXT_METHODS and not _is_module(canonical)):
        return result
    return neutralize(result, OPAQUE)


def _file_name(taint: Taint) -> Taint:
    """Mark the name of a path object as free of folders."""
    paths = frozenset(item for item in taint if PATH_OBJECT in item.neutralized)
    names = without_facts(neutralize(paths, "path"), {PATH_OBJECT, RESOLVED})
    return (taint - paths) | names


def _is_module(canonical: str) -> bool:
    return canonical.partition(".")[0] in {"json", "os", "re", "requests", "httpx"}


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
    if ctx is not None and ctx.calls is not None:
        ctx.calls.bind_references(target, expression, env, ctx)
        path = _access_path(target)
        if path is not None and expression is not None:
            if ctx.calls.bind(path, expression, env, ctx, node):
                record_mutation(path, _read_path(path, env), env, ctx) if path != _path_root(
                    path
                ) else None
                return
    if isinstance(target, ast.Name):
        _clear_descendants(env, target.id)
        if isinstance(expression, ast.Dict) and ctx is not None:
            env[target.id] = CLEAN
            _bind_dict_literal(target.id, expression, env, ctx, node, note)
        else:
            env[target.id] = _record_hop(value, node, target.id, note)
    elif isinstance(target, (ast.Tuple, ast.List)):
        child_note = "unpack" if note == "assignment" else note
        values: Sequence[Optional[ast.expr]] = [None] * len(target.elts)
        if (
            isinstance(expression, (ast.Tuple, ast.List))
            and len(expression.elts) == len(target.elts)
            and not any(isinstance(item, ast.Starred) for item in (*expression.elts, *target.elts))
            and ctx is not None
        ):
            values = expression.elts
        # Evaluate every element first so swaps read the previous values.
        taints = [
            value if item is None or ctx is None else eval_expr(item, env, ctx) for item in values
        ]
        for child, item, taint in zip(target.elts, values, taints):
            _bind_target(child, taint, env, node, child_note, expression=item, ctx=ctx)
    elif isinstance(target, ast.Starred):
        _bind_target(target.value, value, env, node, note, ctx=ctx)
    elif isinstance(target, (ast.Attribute, ast.Subscript)):
        path = _access_path(target)
        changed = path or _access_path(target.value) or _target_root(target)
        if changed is not None:
            record_mutation(changed, value, env, ctx)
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
        if isinstance(statement.op, ast.Add):
            value = without_facts(value, {NOT_TEXT})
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
        _bind_target(statement.target, value, env, statement, "for iteration", ctx=ctx)
        if ctx.calls is not None:
            ctx.calls.bind_references(statement.target, statement.iter, env, ctx)
    elif node.kind == "withenter" and isinstance(statement, ast.withitem):
        value = eval_expr(statement.context_expr, env, ctx)
        if statement.optional_vars is not None:
            dotted = _node_name(statement.context_expr)
            if isinstance(statement.context_expr, ast.Call):
                dotted = _node_name(statement.context_expr.func)
            if dotted and is_clean_context_call(dotted):
                value = CLEAN
            _bind_target(
                statement.optional_vars,
                value,
                env,
                statement,
                "with entry",
                expression=statement.context_expr,
                ctx=ctx,
            )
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
    elif isinstance(statement, ast.match_case):
        subject = getattr(node, "subject", None)
        if subject is not None:
            value = eval_expr(subject, env, ctx)
            for name in sorted(_pattern_names(statement.pattern)):
                _clear_descendants(env, name)
                env[name] = _record_hop(value, statement.pattern, name, "match capture")
        if statement.guard is not None:
            eval_expr(statement.guard, env, ctx)
    elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        if ctx.calls is not None:
            ctx.calls.define(statement, env)
    else:
        _eval_side_effects(statement, env, ctx)
    return env


def _pattern_names(pattern: ast.AST) -> Set[str]:
    names = set()
    for node in ast.walk(pattern):
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
    return names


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


def _runs_calls(node: ast.AST) -> bool:
    """Return whether a node contains a call or a named expression."""
    known = getattr(node, "_canop_runs_calls", None)
    if known is None:
        known = isinstance(node, (ast.Call, ast.NamedExpr))
        for child in ast.iter_child_nodes(node):
            known = _runs_calls(child) or known
        setattr(node, "_canop_runs_calls", known)
    return known


def walk_calls(
    node: Optional[ast.AST], env: Env, ctx: TransferContext
) -> Iterable[Tuple[ast.Call, Env]]:
    """Yield the calls one CFG node runs, with the environment each call sees.

    The environment is updated by named expressions, so callers must pass a copy.
    """
    if node is None or isinstance(
        node,
        (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler),
    ):
        return
    if not _runs_calls(node):
        return
    # Loop and case bodies have their own CFG nodes.
    if isinstance(node, (ast.For, ast.AsyncFor)):
        yield from walk_calls(node.iter, env, ctx)
        return
    if isinstance(node, ast.match_case):
        yield from walk_calls(node.guard, env, ctx)
        return
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        local_env = dict(env)
        for generator in node.generators:
            yield from walk_calls(generator.iter, local_env, ctx)
            taint = eval_expr(generator.iter, local_env, ctx)
            _bind_target(
                generator.target, taint, local_env, generator, "comprehension iteration", ctx=ctx
            )
            for condition in generator.ifs:
                yield from walk_calls(condition, local_env, ctx)
        results = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        for result in results:
            yield from walk_calls(result, local_env, ctx)
        return
    if isinstance(node, ast.NamedExpr):
        yield from walk_calls(node.value, env, ctx)
        eval_expr(node, env, ctx)
        return
    for child in ast.iter_child_nodes(node):
        yield from walk_calls(child, env, ctx)
    if isinstance(node, ast.Call):
        yield node, env
        if ctx.calls is not None:
            for callback in ctx.calls.callbacks(node, env, ctx):
                yield callback, env


def _is_database_name(dotted: str) -> bool:
    words = _NAME_WORD.findall(dotted.rpartition(".")[2])
    return any(word.lower() in _DATABASE_RECEIVER_WORDS for word in words)


def _has_sql_evidence(spec: SinkSpec, call: ast.Call) -> bool:
    """Check for a database-like receiver name or literal SQL text."""
    if _is_database_name(_chained_name(call.func).rpartition(".")[0]):
        return True
    return any(
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and _SQL_STATEMENT.match(node.value) is not None
        for argument in _selected_arguments(spec, call)
        for node in ast.walk(argument)
    )


def match_call_sink(call: ast.Call, ctx: TransferContext) -> Optional[Tuple[SinkSpec, str]]:
    """Return the sink a call reaches and the name used to match it."""
    name = _node_name(call.func)
    chained = not name
    if chained:
        name = _chained_name(call.func)
    if not name and isinstance(call.func, ast.Attribute):
        name = f"().{call.func.attr}"
    if not name:
        return None
    for spec in ctx.specs.match_sinks(name, ctx):
        if chained and spec.kind not in {"sql", "ssrf"} and spec.arg != "receiver":
            continue
        if name.startswith("().") and spec.arg != "receiver":
            continue
        if spec.kind == "sql" and not _has_sql_evidence(spec, call):
            receiver = _NAME_WORD.findall(name.rpartition(".")[0].rpartition(".")[2])
            if receiver and receiver[-1].lower() in _OTHER_EXECUTORS:
                continue
        if _condition_matches(spec, call, ctx):
            return spec, name
    return None


def _http_library(call: ast.Call, ctx: TransferContext) -> str:
    """Return the HTTP library whose function or client a call uses, if it is known."""
    module = ctx.resolve(_node_name(call.func) or "?").rpartition(".")[0]
    if module in {"aiohttp", "httpx", "requests"}:
        return module
    if not isinstance(call.func, ast.Attribute):
        return ""
    client = call.func.value
    if isinstance(client, ast.Call):
        return http_client_library(client.func, ctx.resolve)
    return ctx.http_clients.get(dotted_name(client) or "", "")


def _is_client_name(call: ast.Call, ctx: TransferContext) -> bool:
    """Match ``session.get`` and ``self.client.get``, if nothing else is known about them."""
    if not isinstance(call.func, ast.Attribute):
        return False
    name = dotted_name(call.func.value) or ""
    root, _, attribute = name.partition(".")
    if root not in ctx.params or "." in attribute or (attribute and root not in {"cls", "self"}):
        return False
    words = [word.lower() for word in _NAME_WORD.findall(attribute or root)]
    return (
        bool(words) and words[-1] in _HTTP_CLIENT_WORDS and not _OTHER_CLIENTS & set(words)
    ) and name not in ctx.http_clients


def _condition_matches(spec: SinkSpec, call: ast.Call, ctx: TransferContext) -> bool:
    if spec.condition == "sql_evidence":
        return _has_sql_evidence(spec, call)
    if spec.condition == "object_method":
        # ``re.search`` is a module function, unlike ``connection.search``.
        return _node_name(call.func).partition(".")[0] not in ctx.aliases
    if spec.condition == "http_client":
        return _http_library(call, ctx) in spec.requires_import
    if spec.condition == "http_client_name":
        return _is_client_name(call, ctx)
    if spec.condition == "html_response":
        return all(
            not isinstance(keyword.value, ast.Constant) or "html" in str(keyword.value.value)
            for keyword in call.keywords
            if keyword.arg in {"content_type", "media_type", "mimetype"}
        )
    if spec.condition == "shell_or_string":
        shell = any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in call.keywords
        )
        return shell or not any(
            isinstance(argument, (ast.List, ast.Tuple))
            for argument in _selected_arguments(spec, call)
        )
    if spec.condition == "unsafe_loader":
        loaders = [keyword.value for keyword in call.keywords if keyword.arg == "Loader"]
        return not any(
            ctx.resolve(name).rpartition(".")[2] in _SAFE_YAML_LOADERS
            for name in map(_node_name, [*call.args[1:2], *loaders])
            if name
        )
    if spec.condition in {"allow_pickle", "full_load"}:
        # NumPy loads plain arrays by default, and PyTorch can be limited to weights.
        option = "allow_pickle" if spec.condition == "allow_pickle" else "weights_only"
        enabled = any(
            keyword.arg == option
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in call.keywords
        )
        return enabled == (spec.condition == "allow_pickle")
    return True


def _selected_arguments(spec: SinkSpec, call: ast.Call) -> Sequence[ast.expr]:
    if spec.arg == "any":
        return _call_arguments(call)
    if spec.arg == "receiver":
        return (call.func.value,) if isinstance(call.func, ast.Attribute) else ()
    if isinstance(spec.arg, int) and spec.arg < len(call.args):
        return (call.args[spec.arg],)
    return tuple(item.value for item in call.keywords if item.arg in spec.keywords)


def sink_items(spec: SinkSpec, call: ast.Call, env: Env, ctx: TransferContext) -> List[Item]:
    """Return the unsafe taint that reaches a sink call."""
    taint = CLEAN
    for argument in _selected_arguments(spec, call):
        taint = join(taint, eval_expr(argument, dict(env), ctx))
    hits = is_hit(taint, spec.kind)
    if spec.arg == "receiver":
        return [item for item in hits if PATH_OBJECT in item.neutralized]
    if spec.condition == "html_response":
        return [item for item in hits if not item.neutralized & {OPAQUE, NOT_TEXT}]
    return hits


def _html_return(node: ast.AST, ctx: TransferContext) -> Optional[ast.Call]:
    """Describe a view's return statement as a call, so it can be matched as a sink."""
    if not ctx.html_view or not isinstance(node, ast.Return) or node.value is None:
        return None
    value = node.value
    if isinstance(value, ast.Tuple) and value.elts:
        texts = {
            item.value.lower()
            for part in value.elts[1:]
            for item in ast.walk(part)
            if isinstance(item, ast.Constant) and isinstance(item.value, str)
        }
        if "content-type" in texts and not any("html" in text for text in texts):
            return None
        value = value.elts[0]
    call = ast.Call(func=ast.Name("return", ast.Load()), args=[value], keywords=[])
    return ast.copy_location(call, node)


def collect_findings(cfg, entry_envs, ctx: TransferContext) -> List[RawFinding]:
    """Replay solved block states once and collect deterministic sink findings."""
    findings: Dict[Tuple[str, int, int], RawFinding] = {}
    for block_id in sorted(cfg.blocks):
        env = dict(entry_envs.get(block_id, {}))
        for node in cfg.blocks[block_id].nodes:
            calls = list(walk_calls(node.ast, dict(env), ctx))
            returned = _html_return(node.ast, ctx)
            if returned is not None:
                calls.append((returned, env))
            for call, call_env in calls:
                matched = match_call_sink(call, ctx)
                if matched is not None:
                    spec, sink_name = matched
                    for item in sink_items(spec, call, call_env, ctx):
                        if item.label.startswith("PARAM:"):
                            continue
                        line = getattr(call, "lineno", 0)
                        col = getattr(call, "col_offset", 0)
                        trace = item.trace + (Hop(line, sink_name, "sink", col + 1),)
                        _merge_finding(
                            findings,
                            RawFinding(spec.id, spec, call, (item,), trace),
                        )
                for finding in _summary_call_findings(call, call_env, ctx):
                    _merge_finding(findings, finding)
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


def _summary_call_findings(call: ast.Call, env: Env, ctx: TransferContext) -> List[RawFinding]:
    if ctx.calls is None:
        return []
    return [
        finding
        for applied in ctx.calls.applied(call, dict(env), ctx)
        for finding in _applied_findings(call, applied, ctx)
    ]


def _applied_findings(
    call: ast.Call, applied: AppliedCall, ctx: TransferContext
) -> List[RawFinding]:
    summary = applied.summary
    mapped = applied.mapped
    findings = []
    call_line = getattr(call, "lineno", 0)
    call_col = getattr(call, "col_offset", 0)
    call_hop = Hop(
        call_line,
        summary.qualname,
        f"summary: via {summary.qualname}()",
        call_col + 1,
    )
    specs_by_id = {spec.id: spec for spec in ctx.specs.sinks}
    for parameter_index, sink_hits in summary.param_to_sink.items():
        argument_taint = mapped.get(parameter_index, CLEAN)
        for sink_hit in sink_hits:
            spec = specs_by_id.get(sink_hit.rule_id)
            if spec is None:
                continue
            hits = is_hit(
                neutralize(argument_taint, sink_hit.neutralized_so_far),
                sink_hit.kind,
            )
            for item in hits:
                if item.label.startswith("PARAM:"):
                    continue
                trace = list(item.trace)
                for hop in (call_hop, *sink_hit.path):
                    summary_count = sum(existing.note.startswith("summary") for existing in trace)
                    if hop.note.startswith("summary") and summary_count >= 3:
                        continue
                    trace.append(hop)
                summarized_item = Item(
                    item.label,
                    item.origin,
                    item.neutralized,
                    tuple(trace),
                    item.unknown_guard,
                )
                findings.append(
                    RawFinding(
                        sink_hit.rule_id,
                        spec,
                        call,
                        (summarized_item,),
                        tuple(trace),
                        sink_hit.line,
                        sink_hit.col,
                        sink_hit.name,
                    )
                )
    return findings


def _merge_finding(findings: Dict[Tuple[str, int, int], RawFinding], finding: RawFinding) -> None:
    line = getattr(finding.node, "lineno", 0)
    col = getattr(finding.node, "col_offset", 0)
    key = (finding.rule_id, line, col)
    previous = findings.get(key)
    if previous is None:
        findings[key] = finding
        return
    updated_hits = list(previous.hits)
    for item in finding.hits:
        matched_index = next(
            (index for index, previous_item in enumerate(updated_hits) if previous_item == item),
            None,
        )
        if matched_index is None:
            updated_hits.append(item)
        elif _trace_key(item.trace) < _trace_key(updated_hits[matched_index].trace):
            updated_hits[matched_index] = item
    selected = finding if _trace_key(finding.trace) < _trace_key(previous.trace) else previous
    findings[key] = RawFinding(
        previous.rule_id,
        previous.spec,
        previous.node,
        tuple(updated_hits),
        selected.trace,
        selected.trace_sink_line,
        selected.trace_sink_col,
        selected.trace_sink_name,
    )


def _trace_key(
    trace: Tuple[Hop, ...],
) -> Tuple[int, Tuple[Tuple[int, int, str, str], ...]]:
    return (
        len(trace),
        tuple((hop.line, hop.col, hop.var, hop.note) for hop in trace),
    )
