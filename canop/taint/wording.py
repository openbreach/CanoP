"""Describe findings and the steps that lead to them in plain language."""

import ast
from typing import NamedTuple, Sequence


class Problem(NamedTuple):
    category: str
    title: str
    impact: str
    fix: str
    use: str  # What the dangerous call does with the data.
    context: str  # Where the data is used, as in "safe for HTML".


PROBLEMS = {
    "code": Problem(
        "code-injection",
        "Code injection",
        "An attacker could run their own Python code on this machine.",
        "Never run input as code. Use json.loads() or ast.literal_eval() for data, or a "
        "dictionary of allowed functions.",
        "run as Python code",
        "code",
    ),
    "cmd": Problem(
        "command-injection",
        "Command injection",
        "An attacker could run their own commands on this machine.",
        'Pass the command as a list and keep shell=False, as in subprocess.run(["ping", host]).',
        "run as a system command",
        "the shell",
    ),
    "sql": Problem(
        "sql-injection",
        "SQL injection",
        "An attacker could read, change, or delete data in the database.",
        "Use placeholders and pass the values separately, as in "
        'cursor.execute("... WHERE name = ?", (name,)).',
        "run as part of an SQL statement",
        "SQL",
    ),
    "path": Problem(
        "path-traversal",
        "Path traversal",
        "An attacker could reach files outside the intended folder.",
        "Resolve the path, then check that path.is_relative_to(folder) before using it.",
        "used as a file path",
        "file paths",
    ),
    "ssrf": Problem(
        "ssrf",
        "Server-side request forgery (SSRF)",
        "An attacker could make this machine send requests, for example to internal services.",
        "Only allow hosts from a fixed list, and only http and https addresses.",
        "used as a web address",
        "web addresses",
    ),
    "xss": Problem(
        "xss",
        "Cross-site scripting (XSS)",
        "An attacker could run scripts in another visitor's browser.",
        "Use a template that escapes values, or escape them with markupsafe.escape().",
        "used as HTML without escaping",
        "HTML",
    ),
    "deser": Problem(
        "deserialization",
        "Unsafe deserialization",
        "An attacker could run code on this machine by sending crafted data.",
        "Use a format that only holds data, such as JSON, for anything you did not create.",
        "loaded as Python objects",
        "deserialization",
    ),
    "redirect": Problem(
        "open-redirect",
        "Open redirect",
        "An attacker could use a link to this site to send visitors to a harmful one.",
        "Only redirect to paths on this site, or to hosts from a fixed list.",
        "used as a redirect address",
        "redirects",
    ),
    "ldap": Problem(
        "ldap-injection",
        "LDAP injection",
        "An attacker could change the directory search, for example to get past a login.",
        "Escape values with escape_filter_chars() before adding them to the filter.",
        "used in an LDAP search",
        "LDAP",
    ),
    "template": Problem(
        "template-injection",
        "Template injection",
        "An attacker could run code on this machine through the template.",
        "Keep templates fixed, and pass values as template variables.",
        "run as a template",
        "templates",
    ),
    "xpath": Problem(
        "xpath-injection",
        "XPath injection",
        "An attacker could change the query and read data they should not see.",
        "Pass values as XPath variables instead of adding them to the query.",
        "used in an XPath query",
        "XPath",
    ),
}

_SOURCES = {
    "HTTP_REQUEST": "a web request",
    "URL_PARAMETER": "the address of a web request",
    "HTTP_RESPONSE": "another server's response",
    "STDIN": "user input",
    "ARGV": "the command line",
    "CLI_OPTION": "a command-line option",
    "ENVIRONMENT": "an environment variable",
    "PARAMETER": "a function parameter",
    # Names used by the legacy engine.
    "http.request": "a web request",
    "python.stdin": "user input",
    "python.argv": "the command line",
    "python.environment": "an environment variable",
}
# Steps after which a variable holds the data.
BINDINGS = {
    "assignment": "Saved in {}",
    "augmented assignment": "Added to {}",
    "named expression": "Saved in {}",
    "with entry": "Opened as {}",
    "unpack": "Unpacked into {}",
    "for iteration": "Looped over as {}",
    "comprehension iteration": "Looped over as {}",
    "match capture": "Matched as {}",
    "framework source": "Passed to the function as {}",
}
_EXPRESSIONS = {
    "JoinedStr": "Placed inside a text",
    "FormattedValue": "Placed inside a text",
    "BinOp": "Combined with another value",
    "Call": "Passed through a call",
}
_EXPRESSION_TYPES = {
    name
    for name, kind in vars(ast).items()
    if isinstance(kind, type) and issubclass(kind, ast.expr)
}


def describe_finding(
    kind: str, sources: Sequence[str], sink: str, escaped_for: Sequence[str] = ()
) -> str:
    """Say in one or two sentences which data is used in which dangerous way."""
    text = f"Data from {_join(_name_sources(sources))} is {_use(kind, sink)}."
    if escaped_for:
        text += f" It was made {_safe_for(kind, escaped_for)}."
    return text


def describe_source(label: str) -> str:
    text = f"Comes from {_SOURCES.get(label, label)}"
    if label == "PARAMETER":
        text += ", so it is unsafe if a caller passes untrusted data"
    return text


def describe_sink(kind: str, sink: str) -> str:
    text = _use(kind, sink)
    return text[0].upper() + text[1:]


def describe_step(
    kind: str, note: str, name: str, sink_kind: str, escaped_for: Sequence[str] = ()
) -> str:
    """Describe what happens to the data on its way from the source to the sink."""
    omitted = note.partition(";")[0] if note.startswith("…") else ""
    if kind == "sanitizer":
        text = f"{omitted}, including {name}()" if omitted else f"Passed through {name}()"
        if not escaped_for:
            return f"{text}, which does not make it safe here"
        return f"{text}, which makes it {_safe_for(sink_kind, escaped_for)}"
    if omitted:
        return omitted
    if kind == "summary":
        return f"Passed to {name}()"
    if note in BINDINGS:
        return BINDINGS[note].format(_quoted(name))
    if note.startswith("stored by "):
        return f"Added to {_quoted(name)} by {note.removeprefix('stored by ')}()"
    if note.startswith("checked by "):
        return "Checked, but CanoP cannot tell whether the check makes it safe"
    if note == "call propagation":
        return f"Passed through {name}()"
    if note == "comprehension":
        return "Collected into a new list or similar"
    if name in _EXPRESSIONS:
        return _EXPRESSIONS[name]
    if not name or name in _EXPRESSION_TYPES:
        return "Used in an expression"
    return f"Read from {_quoted(name)}"


def _use(kind: str, sink: str) -> str:
    place = "in the returned page" if sink == "return" else f"by {sink}()"
    return f"{PROBLEMS[kind].use} {place}"


def _safe_for(kind: str, escaped_for: Sequence[str]) -> str:
    contexts = [PROBLEMS[item].context if item in PROBLEMS else item for item in escaped_for]
    return f"safe for {_join(contexts)} but not for {PROBLEMS[kind].context}"


def _name_sources(labels: Sequence[str]) -> Sequence[str]:
    return list(dict.fromkeys(_SOURCES.get(label, label) for label in labels))


def _join(items: Sequence[str]) -> str:
    return " and ".join([", ".join(items[:-1]), items[-1]] if len(items) > 1 else items)


def _quoted(name: str) -> str:
    return f'"{name}"' if "'" in name else f"'{name}'"
