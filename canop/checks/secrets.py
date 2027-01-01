"""Find credentials written in source code."""

import math
import re
from typing import Iterable, Optional, Tuple

from .names import is_password, is_secret, words

_PROVIDERS = {
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "Anthropic API key": r"\bsk-ant-[A-Za-z0-9_\-]{32,}",
    "DigitalOcean token": r"\bdo[opr]_v1_[a-f0-9]{64}\b",
    "GitHub token": r"\b(?:gh[oprsu]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
    "GitLab token": r"\bglpat-[A-Za-z0-9_\-]{20,}",
    "Google API key": r"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])",
    "Hugging Face token": r"\bhf_[A-Za-z0-9]{34,}\b",
    "npm token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "OpenAI API key": r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}",
    "PyPI token": r"\bpypi-AgE[A-Za-z0-9_\-]{50,}",
    "SendGrid API key": r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
    "Shopify token": r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
    "Slack token": r"\bxox[abeoprs]-[0-9]{8,}-[A-Za-z0-9\-]{16,}",
    "Slack webhook": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}",
    "Stripe live key": r"\b[rs]k_live_[A-Za-z0-9]{20,}\b",
}
_PROVIDER = re.compile(
    "|".join(f"(?P<p{index}>{pattern})" for index, pattern in enumerate(_PROVIDERS.values()))
)
_PROVIDER_NAMES = list(_PROVIDERS)
# The header alone appears in code that only recognizes keys.
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----(?:\\n|[\s\"'+])+(?P<key>[A-Za-z0-9+/=]{40,})"
)
_CONNECTION = re.compile(
    r"\b(?:amqps?|mariadb|mongodb|mssql|mysql|postgres|postgresql|redis|rediss)(?:\+\w+)?://"
    r"(?P<user>[^\s:/@\"'{}]*):(?P<password>[^\s@/\"'{}$<>%]{3,})@(?P<host>[^\s/:\"'?]+)"
)
_LOCAL_HOSTS = re.compile(r"^(?:localhost|127\.|0\.0\.0\.0|\[|[\w-]+$|.*\bexample\b)")
_PLACEHOLDER = re.compile(
    r"example|change.?me|placeholder|your|dummy|fake|sample|replace|insert|redacted|foobar"
    r"|^(?:test|secret|pass|password|passwd|pwd|token|none|null|undefined|todo|string|str)\d*$"
    r"|(?:^|[\W_])(?:test|testing|mock|todo|dev)(?:[\W_]|$)|x{3,}|\*{3,}|\.{3}|[<>{}$]|%[(s]"
    r"|^(.)\1*$",
    re.IGNORECASE,
)


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value))


def _entropy(value: str) -> float:
    counts = [value.count(character) / len(value) for character in set(value)]
    return -sum(share * math.log2(share) for share in counts)


def names_something(value: str, name: str) -> bool:
    """Match values that are names themselves, like ``"SMTP_PASSWORD"``."""
    if re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", value):
        return True
    return re.fullmatch(r"[A-Za-z_\-. ]+", value) is not None and (
        is_password(value) or is_secret(value) or set(words(value)) <= set(words(name))
    )


def looks_like_password(value: str) -> bool:
    return len(value) >= 4 and not re.search(r"\s", value) and not is_placeholder(value)


def looks_random(value: str) -> bool:
    """Match generated values, and not words, paths, or dotted names."""
    return (
        len(value) >= 12
        and not re.search(r"\s|://|^[/.]", value)
        and re.search(r"\d", value) is not None
        and re.search(r"[A-Za-z]", value) is not None
        and _entropy(value) >= 3.0
        and not is_placeholder(value)
    )


def scan_text(text: str) -> Iterable[Tuple[str, str, int, str, Optional[str]]]:
    """Yield (rule id, detail, offset, secret, confidence) for credentials in a file.

    Comments are included, because a credential in a comment is just as exposed.
    """
    for match in _PROVIDER.finditer(text):
        secret = match.group()
        tail = secret[-16:]
        if re.search(r"example|x{6,}|(.)\1{7,}", secret, re.IGNORECASE) or len(set(tail)) < 5:
            continue
        name = _PROVIDER_NAMES[int((match.lastgroup or "p0")[1:])]
        yield "secrets.provider-key", name, match.start(), secret, None
    if "PRIVATE KEY" in text:
        for match in _PRIVATE_KEY.finditer(text):
            yield "secrets.private-key", "", match.start(), match.group("key"), None
    if "://" in text:
        for match in _CONNECTION.finditer(text):
            password = match.group("password")
            if is_placeholder(password) or password == match.group("user"):
                continue
            confidence = "LOW" if _LOCAL_HOSTS.match(match.group("host")) else None
            yield "secrets.connection-string", "", match.start(), password, confidence


def redact(text: str, secret: str) -> str:
    """Hide a secret so that reports do not leak it again."""
    if len(secret) >= 8:
        return text.replace(secret, secret[:4] + "****" if len(secret) >= 12 else "****")
    # Short values can also be part of other words.
    return re.sub(rf"(?<![A-Za-z0-9]){re.escape(secret)}(?![A-Za-z0-9])", "****", text)
