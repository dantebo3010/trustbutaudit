"""`.trustbutaudit/config.yml`: optional settings for a repository (design section 13).

Every key is checked. An unknown key or value is an error, so a typo cannot
quietly switch a check off.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast, get_args

import yaml

CONFIG_PATH = Path(".trustbutaudit/config.yml")

FailOn = Literal["critical", "high", "medium", "low", "none"]
FAIL_ON_VALUES: tuple[str, ...] = get_args(FailOn)

# The design's "opengrep" was replaced by the built-in privacy detector
# (docs/decisions/0001-opengrep-taint.md).
ALL_SCANNERS: tuple[str, ...] = ("gitleaks", "trivy", "bandit", "privacy")

# --only areas and the scanner that covers each.
AREA_SCANNERS: dict[str, str] = {
    "secrets": "gitleaks",
    "deps": "trivy",
    "misconfig": "trivy",
    "code": "bandit",
    "privacy": "privacy",
    "ai": "privacy",
}

# The categories of the personal data index.
DATA_CATEGORIES: tuple[str, ...] = (
    "contact",
    "identity",
    "government_id",
    "financial",
    "health",
    "location",
    "child",
)
LAWS: tuple[str, ...] = ("dpdp", "gdpr")

_KEYS = ("fail_on", "exclude", "required_scanners", "sanitizers", "personal_data", "laws")
_PERSONAL_DATA_KEYS = ("add", "ignore")


class ConfigError(Exception):
    """The config file is wrong. The message says what and where."""


@dataclass
class Config:
    fail_on: FailOn = "high"
    exclude: list[str] = field(default_factory=list)
    required_scanners: list[str] = field(default_factory=lambda: list(ALL_SCANNERS))
    sanitizers: list[str] = field(default_factory=list)
    personal_data_add: dict[str, str] = field(default_factory=dict)
    personal_data_ignore: list[str] = field(default_factory=list)
    # Stored for the legal mapping that comes in a later plan.
    laws: list[str] = field(default_factory=list)


def _text_list(path: Path, key: str, value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{path}: '{key}' must be a list of text values")
    return list(value)


def _choices(path: Path, key: str, values: list[str], allowed: tuple[str, ...]) -> list[str]:
    for v in values:
        if v not in allowed:
            raise ConfigError(
                f"{path}: unknown value '{v}' in '{key}'. Use one of: {', '.join(allowed)}"
            )
    return values


def _personal_data(path: Path, value: Any, cfg: Config) -> None:
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: 'personal_data' must have 'add' and/or 'ignore'")
    for key in value:
        if key not in _PERSONAL_DATA_KEYS:
            raise ConfigError(f"{path}: unknown key 'personal_data.{key}'. Known keys: add, ignore")
    add = value.get("add", {})
    if add is None:
        add = {}
    if not isinstance(add, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in add.items()
    ):
        raise ConfigError(
            f"{path}: 'personal_data.add' must map Class.field to a category, "
            "like {Customer.loyalty_ref: contact}"
        )
    for name, category in add.items():
        if category not in DATA_CATEGORIES:
            raise ConfigError(
                f"{path}: unknown category '{category}' for {name} in 'personal_data.add'. "
                f"Use one of: {', '.join(DATA_CATEGORIES)}"
            )
    cfg.personal_data_add = dict(add)
    ignore = value.get("ignore", [])
    cfg.personal_data_ignore = _text_list(path, "personal_data.ignore", ignore or [])


def load_config(path: Path) -> Config:
    """Read the config. A missing file gives the defaults; a wrong one raises ConfigError."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return Config()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: cannot read it ({exc})") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: not valid YAML ({exc})") from exc
    cfg = Config()
    if data is None:
        return cfg
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: the top level must be a set of keys, like 'fail_on: high'")
    for key in data:
        if key not in _KEYS:
            raise ConfigError(f"{path}: unknown key '{key}'. Known keys: {', '.join(_KEYS)}")
    if "fail_on" in data:
        value = data["fail_on"]
        if value not in FAIL_ON_VALUES:
            raise ConfigError(f"{path}: 'fail_on' must be one of: {', '.join(FAIL_ON_VALUES)}")
        cfg.fail_on = cast(FailOn, value)
    if "exclude" in data:
        cfg.exclude = _text_list(path, "exclude", data["exclude"])
    if "required_scanners" in data:
        values = _text_list(path, "required_scanners", data["required_scanners"])
        cfg.required_scanners = _choices(path, "required_scanners", values, ALL_SCANNERS)
    if "sanitizers" in data:
        cfg.sanitizers = _text_list(path, "sanitizers", data["sanitizers"])
    if "personal_data" in data:
        _personal_data(path, data["personal_data"], cfg)
    if "laws" in data:
        cfg.laws = _choices(path, "laws", _text_list(path, "laws", data["laws"]), LAWS)
    return cfg
