"""Run every check on one parsed Python file."""

import ast
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple

from ..taint.python_models import ImportMap
from . import names, secrets
from .rules import CheckRule, load_checks

_BROKEN_HASHES = {"md2", "md4", "md5", "sha", "sha1", "ripemd160"}
_FAST_HASHES = {"sha224", "sha256", "sha384", "sha512", "sha3256", "sha3512", "blake2b", "blake2s"}
_RANDOM_CALLS = {
    "betavariate choice choices expovariate gammavariate gauss getrandbits lognormvariate",
    "normalvariate paretovariate randbytes randint random randrange sample shuffle triangular",
    "uniform vonmisesvariate weibullvariate",
}
_RANDOM_NAMES = {f"random.{name}" for group in _RANDOM_CALLS for name in group.split()}
# Key generators with the keyword and position of the key size.
_KEY_SIZES = {
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": ("key_size", 1),
    "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key": ("key_size", 0),
    "Crypto.PublicKey.RSA.generate": ("bits", 0),
    "Crypto.PublicKey.DSA.generate": ("bits", 0),
    "Cryptodome.PublicKey.RSA.generate": ("bits", 0),
    "Cryptodome.PublicKey.DSA.generate": ("bits", 0),
}
_HTTP_CLIENTS = {"httpx", "requests"}
_WEB_MODULES = {"aiohttp", "django", "fastapi", "flask", "quart", "sanic", "starlette", "tornado"}
_DIGESTS = {"digest", "hexdigest"}
_DEVELOPMENT_WORDS = {"dev", "development", "local", "sandbox", "test", "testing", "tests"}
_EXAMPLE_FOLDERS = {"demo", "demos", "doc", "docs", "example", "examples", "sample", "samples"}
# A function is about a password's hash, not only about passwords.
_HASH_ACTIONS = {"check", "create", "derive", "digest", "encode", "encrypt", "generate", "hash"} | {
    "hashed",
    "make",
    "set",
    "store",
    "verify",
}
_ENTITY_FEATURES = {"xml.sax.handler.feature_external_ges", "xml.sax.handler.feature_external_pes"}


@dataclass
class _Context:
    """Where a node is: its statement and the function around it."""

    statement: Optional[ast.stmt] = None
    function: str = ""


def run_checks(source: str, tree: ast.Module, path: str, others: Sequence[dict] = ()) -> List[dict]:
    """Return findings for one file, in the same form as taint findings.

    Secrets are also hidden in ``others``, which are findings from the same file.
    """
    runner = _Runner(source, tree, path)
    findings = runner.run()
    for secret in sorted(runner.secrets, key=len, reverse=True):
        for item in (*findings, *others):
            item["snippet"] = secrets.redact(item["snippet"], secret)
            for step in item["trace"]:
                if "snippet" in step:
                    step["snippet"] = secrets.redact(step["snippet"], secret)
    return findings


def _literal(node: Optional[ast.AST]) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def _identifiers(node: ast.AST) -> Iterator[str]:
    for item in ast.walk(node):
        if isinstance(item, ast.Name):
            yield item.id
        elif isinstance(item, ast.Attribute):
            yield item.attr
        elif isinstance(item, ast.arg):
            yield item.arg


def _target_name(target: ast.AST) -> str:
    """Name the thing being set, as in ``app.config["SECRET_KEY"]``."""
    if isinstance(target, ast.Subscript):
        key = _literal(target.slice)
        return key if isinstance(key, str) else ""
    if isinstance(target, ast.Attribute):
        return target.attr
    return target.id if isinstance(target, ast.Name) else ""


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


class _Runner:
    def __init__(self, source: str, tree: ast.Module, path: str) -> None:
        self.source = source
        self.tree = tree
        self.path = path
        self.lines = source.split("\n")
        self.rules = load_checks()
        self.findings: Dict[Tuple[str, int], dict] = {}
        self.secrets: Set[str] = set()
        imports: List[ast.stmt] = [
            node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
        ]
        self.imports = ImportMap.build(ast.Module(body=imports, type_ignores=[]))
        self.modules = {name.partition(".")[0] for name in self.imports.imports}
        self.calls = {name: rule for rule in self.rules.values() for name in rule.calls}
        self.references = {name: rule for rule in self.rules.values() for name in rule.references}

    def run(self) -> List[dict]:
        for rule_id, detail, offset, secret, confidence in secrets.scan_text(self.source):
            line = self.source.count("\n", 0, offset) + 1
            col = offset - self.source.rfind("\n", 0, offset)
            self._add(rule_id, line, col, detail, confidence, secret)
        stack: List[Tuple[ast.AST, _Context]] = [(self.tree, _Context())]
        while stack:
            node, context = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._check_defaults(node)
                context = _Context(node, node.name)
            elif isinstance(node, ast.stmt):
                context = _Context(node, context.function)
            self._check(node, context)
            stack.extend((child, context) for child in ast.iter_child_nodes(node))
        return sorted(self.findings.values(), key=lambda item: (item["line"], item["rule_id"]))

    def _add(
        self,
        rule_id: str,
        line: int,
        col: int,
        detail: str = "",
        confidence: Optional[str] = None,
        secret: str = "",
    ) -> None:
        rule: CheckRule = self.rules[rule_id]
        if secret:
            self.secrets.add(secret)
        if confidence is None and _EXAMPLE_FOLDERS & set(PurePosixPath(self.path).parts[:-1]):
            if rule.category in {"configuration", "secrets"} and rule.severity != "CRITICAL":
                confidence = "LOW"
        if (rule_id, line) in self.findings:
            return
        if secret and any(
            key[1] == line and key[0].startswith("secrets.") for key in self.findings
        ):
            return  # A more specific check already reported this secret.
        snippet = "\n".join(self.lines[max(0, line - 2) : line + 1])
        self.findings[rule_id, line] = {
            "rule_id": rule_id,
            "path": self.path,
            "line": line,
            "col": col,
            "severity": rule.severity,
            "confidence": confidence or rule.confidence,
            "category": rule.category,
            "title": rule.title,
            "message": rule.message.format(detail=detail),
            "impact": rule.impact,
            "snippet": snippet,
            "cwe": rule.cwe,
            "fix_hint": rule.fix,
            "source": None,
            "sink": None,
            "trace": [],
            "engine": "checks",
            "taint_mode": None,
        }

    def _report(
        self,
        rule_id: str,
        node: ast.AST,
        detail: str = "",
        confidence: Optional[str] = None,
        secret: str = "",
    ) -> None:
        line, col = getattr(node, "lineno", 1), getattr(node, "col_offset", 0) + 1
        self._add(rule_id, line, col, detail, confidence, secret)

    def _resolve(self, node: ast.AST) -> str:
        """Return an imported object's full name, or nothing for other names."""
        dotted = _dotted(node)
        if not dotted or dotted.partition(".")[0] not in self.imports.aliases:
            return ""
        return self.imports.resolve(dotted)

    def _check(self, node: ast.AST, context: _Context) -> None:
        if isinstance(node, ast.Call):
            self._check_call(node, context)
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
            self._check_reference(node, context)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._check_value(_target_name(target), node.value, node)
                self._check_setting(target, node.value, node)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            self._check_value(_target_name(node.target), node.value, node)
            self._check_setting(node.target, node.value, node)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                name = _literal(key)
                if isinstance(name, str):
                    self._check_value(name, value, value)
        elif isinstance(node, ast.Compare):
            self._check_compare(node)

    # Secrets

    def _check_defaults(self, node: ast.AST) -> None:
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        arguments = node.args
        positional = [*arguments.posonlyargs, *arguments.args]
        defaults = arguments.defaults
        pairs = [
            *zip(positional[len(positional) - len(defaults) :], defaults),
            *zip(arguments.kwonlyargs, arguments.kw_defaults),
        ]
        for argument, default in pairs:
            if default is not None:
                self._check_value(argument.arg, default, default)

    def _check_value(self, name: str, value: ast.AST, node: ast.AST) -> None:
        text = _literal(value)
        if not name or not isinstance(text, str) or not text:
            return
        if secrets.names_something(text, name):
            return
        if names.is_password(name):
            if secrets.looks_like_password(text):
                # A lone word is more often a label or a field name.
                confidence = "LOW" if text.isalpha() else None
                self._report("secrets.hardcoded-password", node, name, confidence, text)
        elif names.is_secret(name):
            if secrets.looks_random(text):
                # A lone "secret" or "token" is often sample data.
                generic = len(names.words(name)) == 1 and len(text) < 20
                confidence = "LOW" if generic else None
                self._report("secrets.hardcoded-secret", node, name, confidence, text)
            elif names.words(name)[-2:] == ["secret", "key"] and not text.isspace():
                # Frameworks sign sessions with this, so even "dev" matters.
                self._report("secrets.hardcoded-secret", node, name, "LOW", text)

    def _check_compare(self, node: ast.Compare) -> None:
        if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            return
        for left, right in ((node.left, node.comparators[0]), (node.comparators[0], node.left)):
            name = _target_name(left)
            if names.is_password(name):
                self._check_value(name, right, node)
            if (
                isinstance(left, ast.Call)
                and isinstance(left.func, ast.Attribute)
                and left.func.attr in _DIGESTS
                and "hmac" in self.modules
                and not isinstance(right, ast.Constant)
            ):
                self._report("crypto.timing-compare", node)

    # Calls and references

    def _check_reference(self, node: ast.AST, context: _Context) -> None:
        rule = self.references.get(self._resolve(node))
        if rule is None:
            return
        # Comparing with a constant, such as ``mode == ssl.CERT_NONE``, sets nothing.
        statement = context.statement
        compared = statement is not None and any(
            isinstance(item, ast.Compare) and any(child is node for child in ast.walk(item))
            for item in ast.walk(statement)
        )
        if not compared:
            self._report(rule.id, node, _dotted(node))

    def _check_call(self, node: ast.Call, context: _Context) -> None:
        for keyword in node.keywords:
            if keyword.arg:
                self._check_value(keyword.arg, keyword.value, keyword.value)
        keywords = {item.arg: item.value for item in node.keywords if item.arg}
        name = self._resolve(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if name in self.calls:
            self._report(self.calls[name].id, node, _dotted(node.func))
        self._check_hash(node, name, keywords, context)
        self._check_random(node, name, context)
        self._check_connections(node, name, keywords)
        self._check_key_size(node, name, keywords)
        self._check_web(node, name, method, keywords)
        self._check_files(node, name, method, keywords)

    def _context_names(self, node: ast.Call, context: _Context) -> List[str]:
        """Return the names that say what a call's result is used for."""
        found = [context.function] if _HASH_ACTIONS & set(names.words(context.function)) else []
        statement = context.statement
        if isinstance(statement, ast.Assign):
            found.extend(_target_name(target) for target in statement.targets)
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
            found.append(_target_name(statement.target))
        for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
            found.extend(_identifiers(argument))
        if statement is not None and not isinstance(
            statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            for item in ast.walk(statement):
                if isinstance(item, ast.keyword) and item.arg:
                    if any(child is node for child in ast.walk(item.value)):
                        found.append(item.arg)
                elif isinstance(item, ast.Dict):
                    found.extend(
                        str(_literal(key))
                        for key, value in zip(item.keys, item.values)
                        if key is not None and any(child is node for child in ast.walk(value))
                    )
        return [name for name in found if name]

    def _check_hash(
        self, node: ast.Call, name: str, keywords: Dict[str, ast.expr], context: _Context
    ) -> None:
        if not name.startswith(("hashlib.", "Crypto.Hash.", "Cryptodome.Hash.")):
            return
        if _literal(keywords.get("usedforsecurity")) is False:
            return
        algorithm = name.split(".")[2 if name.endswith(".new") and name.count(".") > 2 else -1]
        if name == "hashlib.new":
            value = _literal(node.args[0] if node.args else keywords.get("name"))
            algorithm = value if isinstance(value, str) else ""
        algorithm = algorithm.lower().replace("-", "").replace("_", "")
        related = self._context_names(node, context)
        on_password = any(map(names.mentions_password, related))
        if algorithm in _BROKEN_HASHES:
            if on_password:
                self._report("crypto.password-hash", node, algorithm.upper(), "HIGH")
            else:
                confidence = "MEDIUM" if any(map(names.is_security_value, related)) else None
                self._report("crypto.weak-hash", node, algorithm.upper(), confidence)
        elif algorithm in _FAST_HASHES and on_password:
            self._report("crypto.password-hash", node, algorithm.upper())

    def _check_random(self, node: ast.Call, name: str, context: _Context) -> None:
        if name in _RANDOM_NAMES:
            related = self._context_names(node, context)
            confidence = "MEDIUM" if any(map(names.is_security_value, related)) else None
            self._report("crypto.weak-random", node, "", confidence)

    def _check_connections(self, node: ast.Call, name: str, keywords: Dict[str, ast.expr]) -> None:
        if name in {"jwt.decode", "jose.jwt.decode"}:
            options = keywords.get("options")
            unchecked = _literal(keywords.get("verify")) is False
            if isinstance(options, ast.Dict):
                unchecked = unchecked or any(
                    _literal(key) == "verify_signature" and _literal(value) is False
                    for key, value in zip(options.keys, options.values)
                    if key is not None
                )
            algorithms = keywords.get("algorithms")
            if algorithms is not None:
                unchecked = unchecked or any(
                    str(_literal(item)).lower() == "none"
                    for item in ast.walk(algorithms)
                    if isinstance(_literal(item), str)
                )
            if unchecked:
                self._report("jwt.verification-disabled", node)
        elif _literal(keywords.get("verify")) is False and self.modules & _HTTP_CLIENTS:
            self._report("tls.verification-disabled", node)
        elif "aiohttp" in self.modules and any(
            _literal(keywords.get(option)) is False for option in ("ssl", "verify_ssl")
        ):
            self._report("tls.verification-disabled", node)

    def _check_key_size(self, node: ast.Call, name: str, keywords: Dict[str, ast.expr]) -> None:
        if name not in _KEY_SIZES:
            return
        keyword, position = _KEY_SIZES[name]
        size = _literal(
            keywords.get(keyword) or (node.args[position] if len(node.args) > position else None)
        )
        if isinstance(size, int) and size < 2048:
            self._report("crypto.short-key", node, str(size))

    def _check_web(
        self, node: ast.Call, name: str, method: str, keywords: Dict[str, ast.expr]
    ) -> None:
        if method == "run" and "flask" in self.modules and _literal(keywords.get("debug")) is True:
            self._report("config.debug-enabled", node)
        if _literal(keywords.get("host")) == "0.0.0.0":
            self._report("config.bind-all-interfaces", node)
        if method == "set_cookie":
            key = _literal(node.args[0] if node.args else keywords.get("key"))
            label = f"Cookie '{key}'" if isinstance(key, str) else "This cookie"
            if _literal(keywords.get("secure")) is False:
                self._report("config.insecure-cookie", node, label)
            elif (
                "secure" not in keywords
                and isinstance(key, str)
                and (names.is_security_value(key) or "session" in names.words(key))
                and not any(item.arg is None for item in node.keywords)
            ):
                self._report("config.insecure-cookie", node, label)
        if name in {"jinja2.Environment", "jinja2.environment.Environment"}:
            value = keywords.get("autoescape")
            if not any(item.arg is None for item in node.keywords) and (
                value is None or _literal(value) is False
            ):
                # Environments without a web framework often create other kinds of text.
                confidence = None if self.modules & _WEB_MODULES else "LOW"
                self._report("config.autoescape-disabled", node, "", confidence)
        origins = keywords.get("allow_origins", keywords.get("origins"))
        credentials = keywords.get("allow_credentials", keywords.get("supports_credentials"))
        if _literal(credentials) is True and origins is not None:
            if any(_literal(item) == "*" for item in ast.walk(origins)):
                self._report("config.cors-any-origin", node)

    def _check_files(
        self, node: ast.Call, name: str, method: str, keywords: Dict[str, ast.expr]
    ) -> None:
        if name in {"os.chmod", "os.fchmod"} or (method == "chmod" and "pathlib" in self.modules):
            mode = _literal(keywords.get("mode") or (node.args[-1] if node.args else None))
            if isinstance(mode, int) and not isinstance(mode, bool) and mode & 0o002:
                self._report("config.world-writable", node, oct(mode))
        if method == "setFeature" and len(node.args) > 1 and _literal(node.args[1]):
            if self._resolve(node.args[0]) in _ENTITY_FEATURES:
                self._report("config.xml-external-entities", node)
        if name == "lxml.etree.XMLParser" and (
            _literal(keywords.get("resolve_entities")) is True
            or _literal(keywords.get("no_network")) is False
        ):
            self._report("config.xml-external-entities", node)
        if (
            method == "extractall"
            and "tarfile" in self.modules
            and "zipfile" not in self.modules
            and not {"filter", "members"} & keywords.keys()
        ):
            self._report("config.archive-extraction", node)

    # Settings

    def _check_setting(self, target: ast.AST, value: ast.expr, node: ast.AST) -> None:
        name = _target_name(target)
        literal = _literal(value)
        if name == "verify" and literal is False and self.modules & _HTTP_CLIENTS:
            self._report("tls.verification-disabled", node)
        elif name == "check_hostname" and literal is False and "ssl" in self.modules:
            self._report("tls.verification-disabled", node)
        elif name == "WTF_CSRF_ENABLED" and literal is False:
            self._report("config.csrf-disabled", node)
        elif name in {"SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"} and literal is False:
            self._report("config.insecure-cookie", node, name, self._settings_confidence())
        elif name == "DEBUG" and literal is True and self._is_settings(target):
            self._report("config.debug-enabled", node, "", self._settings_confidence())
        elif name == "debug" and literal is True and isinstance(target, ast.Attribute):
            if "flask" in self.modules and _dotted(target.value) in {"app", "application"}:
                self._report("config.debug-enabled", node)
        elif name == "ALLOWED_HOSTS" and isinstance(value, (ast.List, ast.Tuple)):
            if any(_literal(item) == "*" for item in value.elts):
                self._report("config.allowed-hosts", node, "", self._settings_confidence())

    def _is_settings(self, target: ast.AST) -> bool:
        if isinstance(target, ast.Subscript):
            return _dotted(target.value).endswith("config")
        path = PurePosixPath(self.path)
        return "settings" in (*names.words(path.stem), *path.parent.parts)

    def _settings_confidence(self) -> Optional[str]:
        """Settings made for development are expected to be relaxed."""
        return "LOW" if _DEVELOPMENT_WORDS & set(names.words(self.path)) else None
