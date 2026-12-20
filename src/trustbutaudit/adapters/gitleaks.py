"""Gitleaks wrapper. A secret value is never read, kept or logged.

Exact commands (Gitleaks 8.30.1):

* Fixture `two_leaks.json` (no redaction, so tests can prove the parser
  ignores the values; run from a scratch folder of fake secrets)::

      gitleaks dir one --no-banner --report-format json --report-path two.json

* This adapter's real command (redacted, quiet, no verbose output)::

      gitleaks dir <target> --no-banner --redact --log-level error \\
          --exit-code 1 --report-format json --report-path <out_dir>/output

Gitleaks exits 1 when it finds leaks, so 0 and 1 are both fine.
`parse` builds each Finding only from the rule id, description, file and
line numbers. The `Secret` and `Match` fields are never read.
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from trustbutaudit.adapters.base import Area
from trustbutaudit.findings import Finding, Location
from trustbutaudit.fingerprint import secret_fingerprint
from trustbutaudit.toolchain import ToolInfo

FIX = "Remove it from the code, then replace (rotate) the secret: it is already exposed."
# Version of our own mapping of Gitleaks output, not the Gitleaks version.
CHECK_VERSION = 1


def _relative(file: str, target: Path) -> str:
    path = Path(file)
    try:
        path = path.relative_to(target)
    except ValueError:
        pass
    return path.as_posix()


class GitleaksAdapter:
    name = "gitleaks"
    areas: tuple[Area, ...] = ("secrets",)
    ok_exit_codes = frozenset({0, 1})

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        return [
            str(tool.path),
            "dir",
            str(target),
            "--no-banner",
            "--redact",
            "--log-level",
            "error",
            "--exit-code",
            "1",
            "--report-format",
            "json",
            "--report-path",
            str(out_dir / "output"),
        ]

    def parse(self, raw: bytes, target: Path) -> list[Finding]:
        data: Any = json.loads(raw)
        if data is None:
            return []
        if not isinstance(data, list):
            raise ValueError("Gitleaks report is not a list")  # noqa: TRY004
        seen: Counter[tuple[str, str]] = Counter()
        findings: list[Finding] = []
        for item in data:
            rule = str(item["RuleID"])
            path = _relative(str(item["File"]), target)
            occurrence = seen[(rule, path)]
            seen[(rule, path)] += 1
            line = int(item["StartLine"])
            end_line = int(item.get("EndLine", line))
            description = str(item.get("Description") or rule)
            findings.append(
                Finding(
                    id="SECRET",
                    check_version=CHECK_VERSION,
                    fingerprint=secret_fingerprint(rule, path, occurrence),
                    title=description,
                    category="secret",
                    severity="high",
                    confidence="high",
                    location=Location(path, line, end_line),
                    trace=[],
                    data_categories=[],
                    message=f"{description} (rule {rule})",
                    fix=FIX,
                    sources=[],
                    review_points=[],
                )
            )
        return findings
