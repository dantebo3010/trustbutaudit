"""Run scanners in parallel with time limits. A failure is reported, never hidden."""

import re
import subprocess
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from trustbutaudit.adapters.base import Adapter, IsolationError
from trustbutaudit.findings import Finding
from trustbutaudit.toolchain import ToolInfo

_STDERR_MAX = 200
_LONG_RUN = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")


def _safe_tail(stderr: bytes) -> str:
    """The last non-empty stderr line, cut short, with long token-like runs hidden."""
    text = stderr.decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return ""
    return _LONG_RUN.sub("\u2026", lines[-1])[:_STDERR_MAX]


@dataclass
class ScannerError:
    scanner: str
    kind: Literal["missing", "crashed", "timeout", "unreadable"]
    detail: str


@dataclass
class RunResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScannerError] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    seconds: dict[str, float] = field(default_factory=dict)


@dataclass
class _Outcome:
    findings: list[Finding] | None
    error: ScannerError | None
    seconds: float


def _run_one(
    adapter: Adapter,
    tool: ToolInfo | None,
    target: Path,
    timeout: float,
    progress: Callable[[str], None],
) -> _Outcome:
    name = adapter.name
    if tool is None:
        return _Outcome(None, ScannerError(name, "missing", "scanner is not installed"), 0.0)
    progress(f"{name}: started")
    start = time.monotonic()

    def fail(kind: Literal["missing", "crashed", "timeout", "unreadable"], detail: str) -> _Outcome:
        secs = time.monotonic() - start
        progress(f"{name}: failed, {kind} ({secs:.1f}s)")
        return _Outcome(None, ScannerError(name, kind, detail), secs)

    with tempfile.TemporaryDirectory(prefix="tba-") as tmp:
        out_dir = Path(tmp)
        try:
            args = adapter.command(tool, target, out_dir)
        except IsolationError as exc:
            return fail("crashed", str(exc))
        except Exception as exc:  # noqa: BLE001 - an adapter bug must not stop other scanners
            return fail("crashed", f"adapter could not build the command ({type(exc).__name__})")
        try:
            # cwd is the fresh out_dir, never the caller's folder: in CI that is the
            # scanned repo, where Trivy would read trivy.yaml and `python -m`
            # would put the repo first on sys.path.
            proc = subprocess.run(
                args, check=False, capture_output=True, timeout=timeout, shell=False, cwd=out_dir
            )
        except subprocess.TimeoutExpired:
            return fail("timeout", f"stopped after {timeout:g} seconds")
        except OSError as exc:
            return fail("missing", f"could not start: {exc.strerror or exc}")
        if proc.returncode not in adapter.ok_exit_codes:
            tail = _safe_tail(proc.stderr)
            head = f"exit code {proc.returncode}"
            return fail("crashed", f"{head}: {tail}" if tail else head)
        report = out_dir / "output"
        try:
            raw = report.read_bytes() if report.exists() else proc.stdout
            findings = adapter.parse(raw, target)
        except Exception as exc:  # noqa: BLE001 - any parser failure is "unreadable"
            return fail("unreadable", f"could not read output ({type(exc).__name__})")
    secs = time.monotonic() - start
    progress(f"{name}: done ({secs:.1f}s)")
    return _Outcome(findings, None, secs)


def run_all(
    jobs: list[tuple[Adapter, ToolInfo | None]],
    target: Path,
    timeout: float = 600,
    progress: Callable[[str], None] = lambda s: None,
) -> RunResult:
    """Run every job in parallel. `progress` is called from worker threads."""
    result = RunResult()
    if not jobs:
        return result
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = [pool.submit(_run_one, a, t, target, timeout, progress) for a, t in jobs]
        outcomes = [f.result() for f in futures]
    for (adapter, _), out in zip(jobs, outcomes, strict=True):
        if out.error is not None:
            result.errors.append(out.error)
        elif out.findings is not None:
            result.findings.extend(out.findings)
            result.ran.append(adapter.name)
        if out.seconds:
            result.seconds[adapter.name] = out.seconds
    return result
