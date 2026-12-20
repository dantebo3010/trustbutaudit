"""Bandit wrapper: Python code issues.

Exact commands (Bandit 1.9.4):

* Fixture `two.json` (a folder with one `app.py` using `subprocess.call(cmd,
  shell=True)` twice and `yaml.load(data)`; the scratch folder in the file
  names was swapped for `/work/repo`)::

      python -m bandit -r <folder> -f json -o two.json -q

  `empty.json` is the same command on a folder with `x = 1`.

* This adapter's real command (`python` is the interpreter trustbutaudit
  itself runs in)::

      python -m bandit -r <target> -f json -q -o <out_dir>/output

  `BanditAdapter(exclude, skip_dirs)` adds `-x PATTERNS`: for each skipped
  folder name `<target>/<name>/*` and `<target>/*/<name>/*`, and for each
  config `exclude` pattern `<target>/<pattern>`. Bandit matches these with
  `fnmatch` on the full path (where `*` also matches `/`), so our own checks
  and Bandit skip the same files. A pattern holding a comma is left out,
  because `-x` is a comma-separated list.

  It also adds `--ini <out_dir>/bandit.ini`, a file holding only
  `[bandit]`. Without it Bandit reads the repository's own `.bandit`, where
  `skips: B101` silently drops checks (ruling R15: repo scanner settings are
  never used). Inline `# nosec` comments are still honoured.

Bandit exits 1 when it finds issues, so 0 and 1 are both fine.

Bandit's JSON has no function name, so for the fingerprint we read the flagged
line from the file and find the enclosing function with `ast` (parse only,
the code is never run). If the file cannot be read or parsed, both are "".
Bandit's own `code` field is never read. Quoted values in `issue_text` are
replaced with an ellipsis, and the hardcoded-password checks (B105-B107) get
a fixed sentence, because Bandit puts the password itself in their text.
"""

import ast
import glob
import io
import json
import re
import tokenize
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from trustbutaudit.adapters.base import Area
from trustbutaudit.findings import Confidence, Finding, Location, Severity
from trustbutaudit.fingerprint import code_fingerprint
from trustbutaudit.toolchain import ToolInfo

BANDIT_SEVERITY: dict[str, Severity] = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
BANDIT_CONFIDENCE: dict[str, Confidence] = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
# Version of our own mapping of Bandit output, not the Bandit version.
CHECK_VERSION = 1
FIX = "Fix the flagged line or replace it with a safer call. See the Bandit link in the message."


# B105, B106, B107 put the password text itself in issue_text.
_PASSWORD_CHECKS = frozenset({"B105", "B106", "B107"})
PASSWORD_TEXT = "Possible hardcoded password"
_QUOTED = re.compile(r"""'[^']*'|"[^"]*\"""")


def _safe_text(test_id: str, issue_text: str) -> str:
    """Issue text with no literal values: a value must never enter a Finding."""
    if test_id in _PASSWORD_CHECKS:
        return PASSWORD_TEXT
    return _QUOTED.sub("\u2026", issue_text)


_BANDIT_DEFAULT_EXCLUDES = (
    ".svn",
    "CVS",
    ".bzr",
    ".hg",
    ".git",
    "__pycache__",
    ".tox",
    ".eggs",
    "*.egg",
)
_FSTRING_START: int = getattr(tokenize, "FSTRING_START", -1)
_FSTRING_REST: tuple[int, ...] = tuple(
    getattr(tokenize, n) for n in ("FSTRING_MIDDLE", "FSTRING_END") if hasattr(tokenize, n)
)
_STR_PLACEHOLDER = "<str>"
_NUM_PLACEHOLDER = "<num>"
_QUOTED_FALLBACK = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")


def _mask_literals(line: str) -> str:
    """The line with string and number literals replaced by fixed placeholders."""
    try:
        out: list[str] = []
        for tok in tokenize.generate_tokens(io.StringIO(line.strip()).readline):
            if tok.type == tokenize.STRING:
                out.append(_STR_PLACEHOLDER)
            elif tok.type == tokenize.NUMBER:
                out.append(_NUM_PLACEHOLDER)
            elif tok.type == _FSTRING_START:  # Python 3.12+ splits f-strings into pieces
                out.append(_STR_PLACEHOLDER)
            elif tok.type in _FSTRING_REST:
                continue
            elif tok.type not in (tokenize.NEWLINE, tokenize.NL, tokenize.ENDMARKER):
                out.append(tok.string)
        return " ".join(out)
    except (tokenize.TokenError, SyntaxError, IndentationError, ValueError):
        return _QUOTED_FALLBACK.sub(_STR_PLACEHOLDER, line)


def fingerprint_input(test_id: str, line_text: str) -> str:
    """The line text that goes into the fingerprint: never a literal value.

    B105-B107 flag a hardcoded password, so no line text is used for them.
    """
    if test_id in _PASSWORD_CHECKS:
        return ""
    return _mask_literals(line_text)


def _relative(file: str, target: Path) -> str:
    path = Path(file)
    try:
        path = path.relative_to(target)
    except ValueError:
        pass
    return path.as_posix()


class _Source:
    """Lines and enclosing-function lookup for one file; empty if unreadable."""

    def __init__(self, file: Path) -> None:
        self.lines: list[str] = []
        self.functions: list[tuple[int, int, str]] = []
        try:
            text = file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return
        self.lines = text.splitlines()
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                end = node.end_lineno or node.lineno
                self.functions.append((node.lineno, end, node.name))

    def line_text(self, line: int) -> str:
        return self.lines[line - 1] if 0 < line <= len(self.lines) else ""

    def function_at(self, line: int) -> str:
        inside = [f for f in self.functions if f[0] <= line <= f[1]]
        # innermost = the one that starts last
        return max(inside)[2] if inside else ""


class BanditAdapter:
    name = "bandit"
    areas: tuple[Area, ...] = ("code",)
    ok_exit_codes = frozenset({0, 1})

    def __init__(self, exclude: Sequence[str] = (), skip_dirs: Iterable[str] = ()) -> None:
        self.exclude = list(exclude)
        self.skip_dirs = sorted(skip_dirs)

    def _excludes(self, target: Path) -> list[str]:
        root = glob.escape(str(target))
        patterns: list[str] = []
        # `-x` replaces Bandit's own default excludes, so repeat them.
        patterns += [p for name in _BANDIT_DEFAULT_EXCLUDES for p in (f"*/{name}/*", f"*/{name}")]
        for name in self.skip_dirs:
            patterns += [f"{root}/{name}/*", f"{root}/*/{name}/*"]
        patterns += [f"{root}/{p}" for p in self.exclude]
        return [p for p in patterns if "," not in p]

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        excludes = self._excludes(target)
        ini = out_dir / "bandit.ini"
        ini.write_text("[bandit]\n", encoding="utf-8")
        extra = ["--ini", str(ini)]
        if excludes:
            extra += ["-x", ",".join(excludes)]
        return [
            str(tool.path),
            "-m",
            "bandit",
            "-r",
            str(target),
            "-f",
            "json",
            "-q",
            "-o",
            str(out_dir / "output"),
            *extra,
        ]

    def parse(self, raw: bytes, target: Path) -> list[Finding]:
        data: Any = json.loads(raw)
        if not isinstance(data, dict) or "results" not in data:
            raise ValueError("Bandit report has no results list")
        sources: dict[str, _Source] = {}
        seen: Counter[tuple[str, str, str, str]] = Counter()
        findings: list[Finding] = []
        for item in data["results"]:
            check = "BANDIT-" + str(item["test_id"])
            path = _relative(str(item["filename"]), target)
            line = int(item["line_number"])
            if path not in sources:
                sources[path] = _Source(target / path)
            src = sources[path]
            function = src.function_at(line)
            text = fingerprint_input(str(item["test_id"]), src.line_text(line))
            key = (check, path, function, "".join(text.split()))
            occurrence = seen[key]
            seen[key] += 1
            lines = item.get("line_range") or [line]
            issue = _safe_text(str(item["test_id"]), str(item["issue_text"]))
            findings.append(
                Finding(
                    id=check,
                    check_version=CHECK_VERSION,
                    fingerprint=code_fingerprint(check, path, function, text, occurrence),
                    title=issue,
                    category="code",
                    severity=BANDIT_SEVERITY.get(str(item["issue_severity"]).upper(), "low"),
                    confidence=BANDIT_CONFIDENCE.get(str(item["issue_confidence"]).upper(), "low"),
                    location=Location(path, line, int(max(lines))),
                    trace=[],
                    data_categories=[],
                    message=f"{issue} ({check}, {item.get('more_info', '')})".replace(", )", ")"),
                    fix=FIX,
                    sources=[f"bandit:{item['test_id']}"],
                    review_points=[],
                )
            )
        return findings
