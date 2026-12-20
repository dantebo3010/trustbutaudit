"""Privacy adapter: runs our own PD001/PD002 detector (trustbutaudit.flow).

The "tool" is the Python interpreter trustbutaudit runs in. The detector runs
as a child process so the runner's time limit and crash handling apply to it
like to any other scanner::

    python -m trustbutaudit.flow <out_dir>/config.json

The config names the target, the settings from the user's config and the
output file, `<out_dir>/output`: ``{"findings": [...], "incomplete": [[path,
reason], ...], "not_parsed": [[path, reason], ...]}``. `parse` returns the
findings, keeps the incomplete files (parsed, but not checked) in
`self.incomplete` and the files the index could not parse in
`self.not_parsed`.
"""

import json
from pathlib import Path
from typing import Any

from trustbutaudit.adapters.base import Area
from trustbutaudit.findings import Finding
from trustbutaudit.toolchain import ToolInfo


class PrivacyAdapter:
    name = "privacy"
    areas: tuple[Area, ...] = ("privacy", "ai")
    ok_exit_codes = frozenset({0})

    def __init__(
        self,
        sanitizers: list[str],
        exclude: list[str],
        extra: dict[str, str],
        ignore: list[str],
    ) -> None:
        self.sanitizers = list(sanitizers)
        self.exclude = list(exclude)
        self.extra = dict(extra)
        self.ignore = list(ignore)
        # Files that parsed but could not be checked; filled by parse().
        self.incomplete: list[tuple[str, str]] = []
        # Files the personal data index could not parse; filled by parse().
        self.not_parsed: list[tuple[str, str]] = []
        # Model classes and personal fields the index found; None if not reported.
        self.model_classes: int | None = None
        self.personal_fields: int | None = None

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        config_path = out_dir / "config.json"
        config = {
            "root": str(target),
            "output": str(out_dir / "output"),
            "sanitizers": self.sanitizers,
            "exclude": self.exclude,
            "extra": self.extra,
            "ignore": self.ignore,
        }
        config_path.write_text(json.dumps(config), encoding="utf-8")
        return [str(tool.path), "-m", "trustbutaudit.flow", str(config_path)]

    def parse(self, raw: bytes, target: Path) -> list[Finding]:
        # Bad output is always ValueError, like a JSON decode error.
        data: Any = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            raise ValueError("privacy output has no findings list")  # noqa: TRY004
        incomplete = _pairs(data, "incomplete")
        not_parsed = _pairs(data, "not_parsed")
        findings: list[Finding] = []
        for item in data["findings"]:
            if not isinstance(item, dict):
                raise ValueError("privacy output has an entry that is not a finding")  # noqa: TRY004
            try:
                findings.append(Finding.from_dict(item))
            except (KeyError, TypeError) as exc:
                raise ValueError("privacy output has an incomplete finding") from exc
        self.incomplete = incomplete
        self.not_parsed = not_parsed
        self.model_classes = _count(data, "model_classes")
        self.personal_fields = _count(data, "personal_fields")
        return findings


def _count(data: dict[str, Any], key: str) -> int | None:
    value = data.get(key)
    # bool is an int in Python; it is not a count.
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _pairs(data: dict[str, Any], key: str) -> list[tuple[str, str]]:
    """An optional list of [path, reason] pairs from the detector output."""
    items: Any = data.get(key, [])
    if not isinstance(items, list) or not all(
        isinstance(i, list) and len(i) == 2 and all(isinstance(x, str) for x in i) for i in items
    ):
        raise ValueError(f"privacy output has a bad {key} list")
    return [(str(i[0]), str(i[1])) for i in items]
