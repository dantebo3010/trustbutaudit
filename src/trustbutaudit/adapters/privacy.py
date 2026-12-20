"""Privacy adapter: runs our own PD001/PD002 detector (trustbutaudit.flow).

The "tool" is the Python interpreter trustbutaudit runs in. The detector runs
as a child process so the runner's time limit and crash handling apply to it
like to any other scanner::

    python -m trustbutaudit.flow <out_dir>/config.json

The config names the target, the settings from the user's config and the
output file, `<out_dir>/output`, which holds a JSON list of findings.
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
        if not isinstance(data, list):
            raise ValueError("privacy output is not a list of findings")  # noqa: TRY004
        findings: list[Finding] = []
        for item in data:
            if not isinstance(item, dict):
                raise ValueError("privacy output has an entry that is not a finding")  # noqa: TRY004
            try:
                findings.append(Finding.from_dict(item))
            except (KeyError, TypeError) as exc:
                raise ValueError("privacy output has an incomplete finding") from exc
        return findings
