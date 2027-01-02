"""Python-specific import resolution used by the language-neutral specs layer."""

import ast
import re
from typing import Dict, List, Set, Tuple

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


def detect_framework_handler(
    scope: ast.AST,
    module: ast.Module,
) -> Tuple[str, List[str], bool]:
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return "", [], False

    route_decorator = next(
        (
            decorator
            for decorator in scope.decorator_list
            if _decorator_name(decorator).rsplit(".", 1)[-1] in _ROUTE_SUFFIXES
        ),
        None,
    )
    route_param_names: List[str] = []
    if route_decorator is not None:
        name = _decorator_name(route_decorator)
        suffix = name.rsplit(".", 1)[-1]
        if suffix == "route":
            path = _route_path(route_decorator)
            for match in re.findall(r"<(?:([^<>:/]+):)?([^<>]+)>", path):
                converter, param_name = match
                route_param_names.append(param_name)
            return "flask", route_param_names, True

    args = scope.args
    positional = [*args.posonlyargs, *args.args]
    named = {arg.arg: arg for arg in positional}

    if route_decorator is not None:
        path = _route_path(route_decorator)
        for match in re.findall(r"<(?:([^<>:/]+):)?([^<>]+)>", path):
            converter, name = match
            route_param_names.append(name)

    if route_param_names:
        return "flask", route_param_names, True

    if route_decorator is not None:
        fastapi_params: List[str] = []
        for arg in positional:
            annotation = arg.annotation
            if annotation is None:
                fastapi_params.append(arg.arg)
                continue
            name = _annotation_name(annotation)
            if name not in _SAFE_FASTAPI_ANNOTATIONS:
                fastapi_params.append(arg.arg)
        return "fastapi", fastapi_params, True

    if "request" in named:
        return "django", ["request"], True

    parent_methods = {"get", "post", "put", "delete", "patch"}
    if scope.name.lower() in parent_methods and "request" in named:
        return "django", ["request"], True

    return "", [], False


def is_flask_view(scope: ast.AST, imports: Set[str]) -> bool:
    """Return whether a function's return value is sent as an HTML response."""
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    roots = {name.partition(".")[0] for name in imports}
    return (
        "flask" in roots
        and "fastapi" not in roots
        and any(
            _decorator_name(decorator).rpartition(".")[2] in _ROUTE_SUFFIXES
            for decorator in scope.decorator_list
        )
    )


def _annotation_name(annotation: ast.AST) -> str:
    if isinstance(annotation, ast.Name):
        return annotation.id
    if isinstance(annotation, ast.Attribute):
        return annotation.attr
    if isinstance(annotation, ast.Subscript):
        return _annotation_name(annotation.value)
    return ""


def http_request_taint(node: ast.AST, param: str) -> Taint:
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0)
    item = Item(
        "HTTP_REQUEST",
        Origin("HTTP_REQUEST", "attr", line, col),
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
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if scope.args.vararg is not None:
            env[scope.args.vararg.arg] = http_request_taint(scope, scope.args.vararg.arg)
        if scope.args.kwarg is not None:
            env[scope.args.kwarg.arg] = http_request_taint(scope, scope.args.kwarg.arg)
    return env


def is_clean_context_call(dotted: str) -> bool:
    root = dotted.partition(".")[0]
    return dotted in _CLEAN_CONTEXT_CALLS or root in {"open", "threading", "contextlib"}
