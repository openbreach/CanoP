"""Decide what a variable name says about the value it holds."""

import re
from typing import List

_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_SECRET_WORDS = {"apikey", "passphrase", "secret", "token"}
_PASSWORD_WORDS = {"passwd", "password", "pwd"}
_PASSWORD_HINTS = _PASSWORD_WORDS | {"pass"}
_KEY_OWNERS = {"access", "api", "auth", "encryption", "jwt", "private", "secret", "signing"}
_SECURITY_WORDS = (
    _SECRET_WORDS
    | _PASSWORD_WORDS
    | {"auth", "captcha", "credential", "csrf", "nonce", "otp", "salt", "signature", "xsrf"}
)


def words(name: str) -> List[str]:
    return [word.lower() for word in _WORD.findall(name) if not word.isdigit()]


def is_password(name: str) -> bool:
    """Match names that end in a password word, unlike ``password_field``."""
    return words(name)[-1:] != [] and words(name)[-1] in _PASSWORD_WORDS


def is_secret(name: str) -> bool:
    parts = words(name)
    if not parts:
        return False
    if parts[-1] == "key":
        return len(parts) > 1 and parts[-2] in _KEY_OWNERS
    return parts[-1] in _SECRET_WORDS


def mentions_password(name: str) -> bool:
    return not _PASSWORD_HINTS.isdisjoint(words(name))


def is_security_value(name: str) -> bool:
    """Match names of values that attackers must not be able to guess."""
    parts = words(name)
    pairs = set(zip(parts, parts[1:]))
    return (
        not (_SECURITY_WORDS | _PASSWORD_HINTS).isdisjoint(parts)
        or is_secret(name)
        or bool(pairs & {("session", "id"), ("reset", "code"), ("verification", "code")})
    )
