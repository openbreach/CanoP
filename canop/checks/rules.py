"""Load check definitions from YAML."""

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, Tuple

CHECKS_FILE = Path(__file__).parents[1] / "rules" / "checks.yml"
_TEXTS = ("title", "message", "impact", "fix")
_FIELDS = ("id", "engine", "category", "severity", "confidence", "cwe", *_TEXTS)
_OPTIONAL = ("calls", "references")


@dataclass(frozen=True)
class CheckRule:
    id: str
    title: str
    engine: str
    category: str
    severity: str
    confidence: str
    cwe: str
    message: str  # What was found, which can include a detail.
    impact: str  # What can happen because of it.
    fix: str
    calls: Tuple[str, ...] = ()
    references: Tuple[str, ...] = ()


@lru_cache(maxsize=None)
def load_checks(path: Path = CHECKS_FILE) -> Dict[str, CheckRule]:
    import yaml

    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    rules: Dict[str, CheckRule] = {}
    for index, entry in enumerate(document["checks"], 1):
        missing = [name for name in _FIELDS if not isinstance(entry.get(name), str)]
        unknown = sorted(set(entry) - {*_FIELDS, *_OPTIONAL})
        if missing or unknown:
            raise ValueError(f"{path}: entry {index} is missing {missing} or has unknown {unknown}")
        if entry["engine"] != "pattern":
            raise ValueError(f"{path}: 'engine' must be pattern in entry {index}")
        if entry["id"] in rules:
            raise ValueError(f"{path}: duplicate check id {entry['id']!r}")
        rules[entry["id"]] = CheckRule(
            **{name: entry[name] for name in _FIELDS},
            calls=tuple(entry.get("calls", ())),
            references=tuple(entry.get("references", ())),
        )
    return rules
