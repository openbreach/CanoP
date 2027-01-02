"""Functions, classes, and name usage collected from one Python module."""

import ast
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple, Union

FunctionNode = Union[ast.FunctionDef, ast.AsyncFunctionDef]
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
_FIELD_CLASS_BASES = frozenset({"BaseModel", "NamedTuple"})
_PROPERTY_DECORATORS = frozenset({"property", "cached_property"})


@dataclass
class Function:
    """One function, method, or lambda. Lambdas are stored as equivalent functions."""

    node: FunctionNode
    qualname: str
    owner: str = ""  # Class that directly contains this function.
    encloser: str = ""  # Nearest enclosing function.
    kind: str = "function"  # function, method, classmethod, or staticmethod
    is_property: bool = False
    local_names: Set[str] = field(default_factory=set)
    names: Set[str] = field(default_factory=set)
    attributes: Set[str] = field(default_factory=set)
    receiver_fields: Set[str] = field(default_factory=set)
    free_names: Set[str] = field(default_factory=set)
    global_names: Set[str] = field(default_factory=set)

    @property
    def receiver(self) -> str:
        """Name of the ``self`` or ``cls`` parameter, or an empty string."""
        if self.kind not in {"method", "classmethod"}:
            return ""
        positional = [*self.node.args.posonlyargs, *self.node.args.args]
        return positional[0].arg if positional else ""


@dataclass
class ClassInfo:
    node: ast.ClassDef
    qualname: str
    encloser: str = ""
    bases: List[str] = field(default_factory=list)
    has_external_base: bool = False
    methods: Dict[str, str] = field(default_factory=dict)


class SymbolTable:
    """Resolve in-file functions, classes, and methods using Python scoping rules."""

    def __init__(self, module: ast.Module) -> None:
        self.module = module
        self.functions: Dict[str, Function] = {}
        self.classes: Dict[str, ClassInfo] = {}
        self.function_by_node: Dict[int, Function] = {}
        self.class_by_node: Dict[int, ClassInfo] = {}
        self.property_names: Set[str] = set()
        self._families: Dict[str, Tuple[str, ...]] = {}
        self._members: Dict[str, Set[str]] = {}
        self._collect(module, "", "", "")
        self.module_names = _bound_names(module) | {
            name for name in (*self.functions, *self.classes) if "." not in name
        }
        for info in self.classes.values():
            self._resolve_bases(info)
        for info in list(self.classes.values()):
            self._add_field_constructor(info)
        for function in self.functions.values():
            self._collect_usage(function)
        self._close_free_names()
        self._close_receiver_fields()

    def lookup(self, name: str, encloser: str) -> str:
        """Return the qualified name a bare ``name`` refers to, or an empty string."""
        scope = encloser
        while scope:
            candidate = f"{scope}.{name}"
            if candidate in self.functions or candidate in self.classes:
                return candidate
            function = self.functions.get(scope)
            scope = function.encloser if function is not None else ""
        return name if name in self.functions or name in self.classes else ""

    def mro(self, class_name: str) -> List[str]:
        """Return in-file classes in depth-first method resolution order."""
        result: List[str] = []
        stack = [class_name]
        while stack:
            current = stack.pop()
            if current in result or current not in self.classes:
                continue
            result.append(current)
            stack.extend(reversed(self.classes[current].bases))
        return result

    def family(self, class_name: str) -> Tuple[str, ...]:
        """Return in-file ancestors and descendants, which share instance state."""
        if class_name not in self._families:
            related = self.mro(class_name)
            related.extend(
                name
                for name in sorted(self.classes)
                if name not in related and class_name in self.mro(name)
            )
            self._families[class_name] = tuple(related)
        return self._families[class_name]

    def method(self, class_name: str, name: str, skip_first: bool = False) -> str:
        for candidate in self.mro(class_name)[1 if skip_first else 0 :]:
            method = self.classes[candidate].methods.get(name)
            if method is not None:
                return method
        return ""

    def members(self, class_name: str) -> Set[str]:
        """Return the names a class and its in-file relatives define or assign."""
        if class_name not in self._members:
            names: Set[str] = set()
            for related in self.family(class_name):
                info = self.classes[related]
                names.update(info.methods)
                for statement in class_body(info.node):
                    names |= _bound_names(statement)
                names.update(
                    node.attr
                    for node in ast.walk(info.node)
                    if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store)
                )
            self._members[class_name] = names
        return self._members[class_name]

    def _collect(self, parent: ast.AST, prefix: str, owner: str, encloser: str) -> None:
        for node in ast.iter_child_nodes(parent):
            if isinstance(node, ast.ClassDef):
                qualname = f"{prefix}.{node.name}" if prefix else node.name
                info = ClassInfo(node, qualname, encloser)
                self.classes[qualname] = info
                self.class_by_node[id(node)] = info
                self._collect(node, qualname, qualname, encloser)
            elif isinstance(node, _FUNCTIONS):
                qualname = f"{prefix}.{node.name}" if prefix else node.name
                self._add_function(node, node, qualname, owner, encloser)
                self._collect(node, qualname, "", qualname)
            elif isinstance(node, ast.Lambda):
                name = f"<lambda:{node.lineno}:{node.col_offset}>"
                qualname = f"{encloser}.{name}" if encloser else name
                self._add_function(node, _lambda_function(node, name), qualname, "", encloser)
                self._collect(node, qualname, "", qualname)
            else:
                self._collect(node, prefix, owner, encloser)

    def _add_function(
        self, key: ast.AST, node: FunctionNode, qualname: str, owner: str, encloser: str
    ) -> None:
        decorators = {_last_name(decorator) for decorator in node.decorator_list}
        kind = "function"
        if owner:
            kind = "method"
            if "staticmethod" in decorators or node.name == "__new__":
                kind = "staticmethod"
            elif "classmethod" in decorators:
                kind = "classmethod"
        is_property = bool(owner) and bool(decorators & _PROPERTY_DECORATORS)
        function = Function(node, qualname, owner, encloser, kind, is_property)
        self.function_by_node[id(key)] = function
        if owner:
            if decorators & {"setter", "deleter"}:
                # Keep the getter under the property's name.
                function.qualname = qualname = f"{qualname}@{node.lineno}"
            else:
                self.classes[owner].methods[node.name] = qualname
            if is_property:
                self.property_names.add(node.name)
        self.functions[qualname] = function

    def _resolve_bases(self, info: ClassInfo) -> None:
        for base in info.node.bases:
            name = base.id if isinstance(base, ast.Name) else ""
            resolved = self.lookup(name, info.encloser) if name else ""
            if resolved in self.classes and resolved != info.qualname:
                info.bases.append(resolved)
            elif name != "object":
                info.has_external_base = True

    def _add_field_constructor(self, info: ClassInfo) -> None:
        """Model the generated ``__init__`` of dataclasses and similar classes."""
        if "__init__" in info.methods:
            return
        decorators = {_last_name(decorator) for decorator in info.node.decorator_list}
        bases = {_last_name(base) for base in info.node.bases}
        if "dataclass" not in decorators and not bases & _FIELD_CLASS_BASES:
            return
        fields = [
            statement
            for name in reversed(self.mro(info.qualname))
            for statement in self.classes[name].node.body
            if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name)
        ]
        names = list(
            dict.fromkeys(item.target.id for item in fields if isinstance(item.target, ast.Name))
        )
        if not names or "self" in names:
            return
        body = "; ".join(f"self.{name} = {name}" for name in names)
        source = f"def __init__(self, {', '.join(names)}): {body}"
        node = ast.parse(source).body[0]
        assert isinstance(node, ast.FunctionDef)
        annotations = {
            item.target.id: item.annotation for item in fields if isinstance(item.target, ast.Name)
        }
        for child in ast.walk(node):
            if hasattr(child, "lineno"):
                ast.copy_location(child, info.node)
        for argument in node.args.args[1:]:
            argument.annotation = annotations[argument.arg]
        self._add_function(node, node, f"{info.qualname}.__init__", info.qualname, info.encloser)

    def _collect_usage(self, function: Function) -> None:
        function.local_names = _local_names(function.node)
        receiver = function.receiver
        attribute_bases = set()
        bare_receiver = False
        for node in _body_nodes(function.node):
            if isinstance(node, ast.Attribute):
                function.attributes.add(node.attr)
                if isinstance(node.value, ast.Name) and node.value.id == receiver:
                    attribute_bases.add(id(node.value))
                    function.receiver_fields.add(node.attr)
            elif isinstance(node, ast.Name):
                function.names.add(node.id)
        if receiver:
            bare_receiver = any(
                isinstance(node, ast.Name)
                and node.id == receiver
                and id(node) not in attribute_bases
                for node in _body_nodes(function.node)
            )
        if bare_receiver or (receiver and "super" in function.names):
            function.receiver_fields.add("*")

        enclosing_names: Set[str] = set()
        scope = function.encloser
        while scope:
            enclosing_names |= self.functions[scope].local_names or _local_names(
                self.functions[scope].node
            )
            scope = self.functions[scope].encloser
        outside = function.names - function.local_names
        function.free_names = outside & enclosing_names
        function.global_names = (outside - enclosing_names) & self.module_names

    def _close_free_names(self) -> None:
        """Let nested functions pass through closure variables used by their siblings."""
        nested = [function for function in self.functions.values() if function.encloser]
        changed = True
        while changed:
            changed = False
            for function in nested:
                for name in sorted(function.names):
                    callee = self.functions.get(self.lookup(name, function.qualname))
                    if callee is None or not callee.encloser or callee is function:
                        continue
                    extra = callee.free_names - function.local_names - function.free_names
                    if extra and callee.encloser != function.qualname:
                        function.free_names |= extra
                        changed = True

    def _close_receiver_fields(self) -> None:
        """Add the instance fields used by methods that each method may call."""
        for class_name in self.classes:
            family = self.family(class_name)
            by_name: Dict[str, List[Function]] = {}
            for related in family:
                for name, qualname in self.classes[related].methods.items():
                    by_name.setdefault(name, []).append(self.functions[qualname])
            universe = {
                attribute
                for methods in by_name.values()
                for method in methods
                for attribute in method.receiver_fields
            }
            members = [
                function for function in self.functions.values() if function.owner == class_name
            ]
            changed = True
            while changed:
                changed = False
                for function in members:
                    before = len(function.receiver_fields)
                    if "*" in function.receiver_fields:
                        function.receiver_fields |= universe
                    for attribute in list(function.receiver_fields):
                        for method in by_name.get(attribute, ()):
                            function.receiver_fields |= method.receiver_fields
                    changed = changed or len(function.receiver_fields) != before


def class_body(node: ast.ClassDef) -> List[ast.stmt]:
    """Return the class statements that run when the class is defined."""
    return [item for item in node.body if not isinstance(item, (*_FUNCTIONS, ast.ClassDef))]


def _lambda_function(node: ast.Lambda, name: str) -> ast.FunctionDef:
    function = ast.parse("def _lambda(): return None").body[0]
    assert isinstance(function, ast.FunctionDef)
    function.name = name
    function.args = node.args
    statement = ast.Return(value=node.body)
    function.body = [ast.copy_location(statement, node.body)]
    return ast.copy_location(function, node)


def _last_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _body_nodes(node: FunctionNode) -> Iterable[ast.AST]:
    """Walk a function body, including nested scopes that close over its names."""
    for statement in node.body:
        yield from ast.walk(statement)


def _local_names(node: FunctionNode) -> Set[str]:
    arguments = node.args
    names = {
        argument.arg
        for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
    }
    names.update(item.arg for item in (arguments.vararg, arguments.kwarg) if item is not None)
    return names | _bound_names(node)


def _bound_names(scope: ast.AST) -> Set[str]:
    """Names bound directly in a scope, excluding ``global`` and ``nonlocal`` names."""
    names: Set[str] = set()
    outer: Set[str] = set()
    body = scope.body if isinstance(scope, (*_FUNCTIONS, ast.Module)) else []
    stack: List[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            names.add(node.name)
        if isinstance(node, _SCOPES):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(item.asname or item.name.split(".", 1)[0] for item in node.names)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            outer.update(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
        stack.extend(ast.iter_child_nodes(node))
    return names - outer


def annotated_classes(
    annotation: Optional[ast.AST], table: SymbolTable, encloser: str
) -> List[str]:
    """Return in-file classes named by a type annotation."""
    if annotation is None:
        return []
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            return []
    resolved = {
        table.lookup(node.id, encloser)
        for node in ast.walk(annotation)
        if isinstance(node, ast.Name)
    }
    return sorted(name for name in resolved if name in table.classes)
