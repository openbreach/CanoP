"""Python-specific import resolution used by the language-neutral specs layer."""

import ast
import re
from functools import lru_cache
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from .lattice import Hop, Item, Origin, Taint


class ImportMap:
    def __init__(self, aliases: Dict[str, str], imports: Set[str]) -> None:
        self.aliases = dict(aliases)
        self.imports = set(imports)
        self.params: Set[str] = set()

    @classmethod
    def build(cls, module_ast: ast.Module) -> "ImportMap":
        aliases: Dict[str, str] = {}
        imports: Set[str] = set()
        for statement in _import_statements(module_ast):
            if isinstance(statement, ast.Import):
                for item in statement.names:
                    imports.add(item.name)
                    if item.asname:
                        aliases[item.asname] = item.name
                    else:
                        root = item.name.split(".", 1)[0]
                        aliases[root] = root
            elif isinstance(statement, ast.ImportFrom):
                # Relative imports keep their leading dots, as in ``.db.connect``.
                prefix = "." * statement.level
                if statement.module:
                    prefix += statement.module + "."
                    if not statement.level:
                        imports.add(statement.module)
                for item in statement.names:
                    if item.name == "*":
                        continue
                    name = item.asname or item.name
                    if statement.level:
                        # Often the fallback for a library that is not installed.
                        aliases.setdefault(name, prefix + item.name)
                    else:
                        aliases[name] = prefix + item.name
        return cls(aliases, imports)

    def resolve(self, dotted: str) -> str:
        if not isinstance(dotted, str) or not dotted:
            raise ValueError("dotted name must be a non-empty string")
        root, separator, suffix = dotted.partition(".")
        if root in self.params or root not in self.aliases:
            return dotted
        canonical = self.aliases[root]
        return canonical + (separator + suffix if separator else "")


def _import_statements(scope: ast.AST) -> List[ast.AST]:
    """Return a scope's imports, including those inside ``try`` and ``if`` blocks."""
    found: List[ast.AST] = []
    stack = list(reversed(list(ast.iter_child_nodes(scope))))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found.append(node)
        elif isinstance(node, ast.stmt) and not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            stack.extend(reversed(list(ast.iter_child_nodes(node))))
        elif isinstance(node, (ast.ExceptHandler, ast.match_case)):
            stack.extend(reversed(node.body))
    return found


def local_imports(scope: ast.AST) -> ImportMap:
    """Return the imports made directly inside a function."""
    imports = _import_statements(scope)
    return ImportMap.build(ast.Module(body=imports, type_ignores=[]))  # type: ignore[arg-type]


def dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return None if base is None else f"{base}.{node.attr}"
    return None


_HTTP_CLIENTS = {
    "aiohttp.ClientSession": "aiohttp",
    "httpx.AsyncClient": "httpx",
    "httpx.Client": "httpx",
    "requests.Session": "requests",
    "requests.session": "requests",
    "requests.sessions.Session": "requests",
}


def http_client_library(node: ast.AST, resolve: Callable[[str], str]) -> str:
    """Return the library of a client class such as ``requests.Session``."""
    name = dotted_name(node)
    return _HTTP_CLIENTS.get(resolve(name), "") if name else ""


def find_http_clients(scope: ast.AST, imports: ImportMap) -> Dict[str, str]:
    """Return the names that hold an HTTP client in a scope, and the client's library."""
    roots = {name.partition(".")[0] for name in imports.imports}
    if roots.isdisjoint(_HTTP_CLIENTS.values()):
        return {}
    found: Dict[str, str] = {}
    for node in ast.walk(scope):
        targets: List[ast.AST] = []
        value: Optional[ast.AST] = None
        annotation: Optional[ast.AST] = None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value, annotation = [node.target], node.value, node.annotation
        elif isinstance(node, ast.NamedExpr):
            targets, value = [node.target], node.value
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            targets, value = [node.optional_vars], node.context_expr
        elif isinstance(node, ast.arg) and node.annotation is not None:
            targets, annotation = [ast.Name(node.arg, ast.Store())], node.annotation
        value = value.value if isinstance(value, ast.Await) else value
        library = ""
        if isinstance(value, ast.Call):
            library = http_client_library(value.func, imports.resolve)
        for part in ast.walk(annotation) if annotation is not None and not library else ():
            library = library or http_client_library(part, imports.resolve)
        for name in filter(None, map(dotted_name, targets)) if library else ():
            found[name] = library
            if isinstance(node, ast.AnnAssign) and "." not in name:
                found[f"self.{name}"] = library  # Possibly a field of a class.
    return found


_ROUTE_SUFFIXES = (
    "route",
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "api_route",
    "websocket",
)
_ROUTE_VARIABLE = re.compile(r"<(?:([^<>:/()]+)(?:\([^<>]*\))?:)?([^<>]+)>")
# Flask converters whose values cannot contain arbitrary text.
_SAFE_CONVERTERS = {"any", "float", "int", "uuid"}
_NUMBER_NAME = re.compile(
    r"(?:^|_)(?:count|day|id|index|limit|month|num|number|offset|page|pk|year)$"
)
_VIEW_METHODS = {"delete", "dispatch", "get", "patch", "post", "put"}
_DJANGO_RESPONSES = ("django.http.", "django.shortcuts.", "rest_framework.response.")
_SAFE_FASTAPI_ANNOTATIONS = {
    "int",
    "float",
    "bool",
    "UUID",
    "UUID1",
    "UUID3",
    "UUID4",
    "UUID5",
    "Enum",
    "datetime",
}
_CLEAN_CONTEXT_CALLS = {
    "open",
    "threading.Lock",
    "contextlib.suppress",
    "suppress",
}


def _decorator_name(decorator: ast.AST) -> str:
    if isinstance(decorator, ast.Call):
        decorator = decorator.func
    if isinstance(decorator, ast.Name):
        return decorator.id
    if isinstance(decorator, ast.Attribute):
        base = "?"
        if isinstance(decorator.value, ast.Name):
            base = decorator.value.id
        elif isinstance(decorator.value, ast.Attribute):
            base = _decorator_name(decorator.value)
        return f"{base}.{decorator.attr}"
    return ""


def _route_path(decorator: ast.AST) -> str:
    if not isinstance(decorator, ast.Call) or not decorator.args:
        return ""
    value = decorator.args[0]
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else ""


def _is_route(decorator: ast.AST) -> bool:
    """Match ``@app.get("/path")``, but not ``@mock.patch("package.name")``."""
    name = _decorator_name(decorator)
    if (
        name.rpartition(".")[2] not in _ROUTE_SUFFIXES
        or name == "patch"
        or name.endswith("mock.patch")
    ):
        return False
    path = decorator.args[0] if isinstance(decorator, ast.Call) and decorator.args else None
    return not isinstance(path, ast.Constant) or str(path.value)[:1] in {"", "/", "<"}


def detect_framework_handler(
    scope: ast.AST,
    module: ast.Module,
) -> Tuple[str, List[str], bool]:
    """Return a handler's framework and the parameters that hold request data."""
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return "", [], False

    args = scope.args
    positional = [*args.posonlyargs, *args.args]
    route = next((item for item in scope.decorator_list if _is_route(item)), None)
    if route is not None:
        variables = _ROUTE_VARIABLE.findall(_route_path(route))
        if variables or _decorator_name(route).rpartition(".")[2] == "route":
            safe = {name for converter, name in variables if converter in _SAFE_CONVERTERS}
            return "flask", [name for _, name in variables if name not in safe], True
        defaults = dict(zip([arg.arg for arg in reversed(positional)], reversed(args.defaults)))
        defaults |= {
            arg.arg: value for arg, value in zip(args.kwonlyargs, args.kw_defaults) if value
        }
        params = [
            arg.arg
            for arg in (*positional, *args.kwonlyargs)
            if not _is_safe_annotation(arg.annotation)
            and not _is_enum(arg.annotation, defaults.get(arg.arg), module)
        ]
        return "fastapi", params, True

    if "request" in {arg.arg for arg in positional}:
        return "django", ["request"], True
    return "", [], False


def django_url_parameters(scope: ast.AST, module: ast.Module) -> List[str]:
    """Return the parameters that a Django view receives from the URL.

    The URL patterns are in another file, so their types are unknown. Names such as
    ``pk`` are left out, because they are nearly always numbers.
    """
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    imports = _module_imports(module)
    if not any(name.partition(".")[0] in {"django", "rest_framework"} for name in imports.imports):
        return []
    names = [arg.arg for arg in (*scope.args.posonlyargs, *scope.args.args)]
    if names[1:2] == ["request"] and scope.name in _VIEW_METHODS:
        used = 2
    elif names[:1] == ["request"] and _is_django_view(scope, module, imports):
        used = 1
    else:
        return []
    params = [*scope.args.posonlyargs, *scope.args.args][used:] + scope.args.kwonlyargs
    return [
        arg.arg
        for arg in params
        if not _is_safe_annotation(arg.annotation) and not is_number_name(arg.arg)
    ]


def _is_django_view(scope: ast.AST, module: ast.Module, imports: ImportMap) -> bool:
    """Match functions that return a response and are not called in their own file."""
    returned = [
        dotted_name(node.value.func)
        for node in ast.walk(scope)
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Call)
    ]
    if not any(name and imports.resolve(name).startswith(_DJANGO_RESPONSES) for name in returned):
        return False
    return not any(
        isinstance(node, ast.Call) and dotted_name(node.func) == getattr(scope, "name", "")
        for node in ast.walk(module)
    )


@lru_cache(maxsize=4)
def _module_imports(module: ast.Module) -> ImportMap:
    return ImportMap.build(module)


def is_number_name(name: str) -> bool:
    return _NUMBER_NAME.search(name) is not None


def is_flask_view(scope: ast.AST, imports: Set[str]) -> bool:
    """Return whether a function's return value is sent as an HTML response."""
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    roots = {name.partition(".")[0] for name in imports}
    return "flask" in roots and "fastapi" not in roots and any(map(_is_route, scope.decorator_list))


def _is_safe_annotation(annotation: Optional[ast.AST]) -> bool:
    """Return whether a framework converts a parameter to something other than text."""
    if isinstance(annotation, ast.BinOp):
        sides = (annotation.left, annotation.right)
        return all(_is_none(side) or _is_safe_annotation(side) for side in sides)
    if isinstance(annotation, ast.Subscript):
        name = (dotted_name(annotation.value) or "").rpartition(".")[2]
        inner = annotation.slice
        parts: Sequence[ast.AST] = inner.elts if isinstance(inner, ast.Tuple) else (inner,)
        if name == "Annotated":
            return _is_safe_annotation(parts[0])
        return name in {"Optional", "Union"} and all(
            _is_none(part) or _is_safe_annotation(part) for part in parts
        )
    name = "" if annotation is None else dotted_name(annotation) or ""
    return name.rpartition(".")[2] in _SAFE_FASTAPI_ANNOTATIONS


def _is_enum(annotation: Optional[ast.AST], default: Optional[ast.AST], module: ast.Module) -> bool:
    """Match ``size: Size = Size.small``, and enums defined in the same file."""
    name = dotted_name(annotation) if annotation is not None else None
    if name is None:
        return False
    if isinstance(default, ast.Attribute) and dotted_name(default.value) == name:
        return True
    return any(
        isinstance(node, ast.ClassDef)
        and node.name == name
        and any((dotted_name(base) or "").endswith(("Enum", "Flag")) for base in node.bases)
        for node in module.body
    )


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def http_request_taint(node: ast.AST, param: str, label: str = "HTTP_REQUEST") -> Taint:
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0)
    item = Item(
        label,
        Origin(label, "attr", line, col),
        frozenset(),
        (Hop(line, param, "framework source", col + 1),),
    )
    return frozenset({item})


def init_handler_env(scope: ast.AST, module: ast.Module) -> Dict[str, Taint]:
    framework, params, detected = detect_framework_handler(scope, module)
    if not detected:
        return {}
    env: Dict[str, Taint] = {}
    for param in params:
        env[param] = http_request_taint(scope, param)
    for param in django_url_parameters(scope, module) if framework == "django" else ():
        env[param] = http_request_taint(scope, param, "URL_PARAMETER")
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if scope.args.vararg is not None:
            env[scope.args.vararg.arg] = http_request_taint(scope, scope.args.vararg.arg)
        if scope.args.kwarg is not None:
            env[scope.args.kwarg.arg] = http_request_taint(scope, scope.args.kwarg.arg)
    return env


def is_clean_context_call(dotted: str) -> bool:
    root = dotted.partition(".")[0]
    return dotted in _CLEAN_CONTEXT_CALLS or root in {"open", "threading", "contextlib"}
