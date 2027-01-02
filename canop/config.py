"""Read ``.canop.yml``, a project's own limits and ignore patterns."""

from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

import yaml

CONFIG_NAME = ".canop.yml"
GRADES = ("F", "D", "C", "B", "A", "A+")  # From worst to best.
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class ConfigError(ValueError):
    """Raised when ``.canop.yml`` cannot be used."""


@dataclass(frozen=True)
class Config:
    """Settings of one project. ``None`` and 0 mean that there is no limit."""

    min_grade: Optional[str] = None
    fail_on: Optional[str] = None  # Lowest severity that fails.
    ignore: Tuple[str, ...] = ()
    max_findings: int = 0


def load_config(root: Path) -> Config:
    path = Path(root) / CONFIG_NAME
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return Config()
    except (yaml.YAMLError, UnicodeError) as exc:
        raise ConfigError(f"{CONFIG_NAME} is not valid YAML: {exc}") from exc
    if data is None:
        return Config()
    if not isinstance(data, dict):
        raise ConfigError(f"{CONFIG_NAME} must contain settings such as 'min_grade: B'")
    unknown = sorted(str(key) for key in data if key not in Config.__dataclass_fields__)
    if unknown:
        raise ConfigError(f"{CONFIG_NAME} has unknown settings: {', '.join(unknown)}")
    severities = [item.upper() for item in _texts(data, "fail_on")]
    if not set(severities) <= set(SEVERITIES):
        raise ConfigError(f"{CONFIG_NAME}: fail_on accepts {', '.join(reversed(SEVERITIES))}")
    return Config(
        min_grade=_grade(data.get("min_grade")),
        fail_on=min(severities, key=SEVERITIES.index, default=None),
        ignore=tuple(_texts(data, "ignore")),
        max_findings=_count(data.get("max_findings")),
    )


def _texts(data: dict, key: str) -> List[str]:
    value = data.get(key)
    values = [] if value is None else value if isinstance(value, list) else [value]
    if not all(isinstance(item, str) for item in values):
        raise ConfigError(f"{CONFIG_NAME}: {key} must be a list of text values")
    return values


def _grade(value: object) -> Optional[str]:
    if value is None:
        return None
    grade = str(value).upper()
    if grade not in GRADES:
        raise ConfigError(f"{CONFIG_NAME}: min_grade accepts {', '.join(reversed(GRADES))}")
    return grade


def _count(value: object) -> int:
    if value is None:
        return 0
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ConfigError(f"{CONFIG_NAME}: max_findings must be 0 or a positive number")
    return value
